# Authentication: sealed frames

Per-frame authentication for CSFL v1. A frame may carry a symmetric MAC so a
node can tell "sent by someone who holds a fleet key" from "sent by anyone in
range". The reference implementation is `csfl-sync/src/auth.rs` (keys, HMAC,
key ring) and `csfl-sync/src/wire.rs` (`seal`, `open`, the trailer); every
claim about bytes and sizes below is checked by their tests.

## What it does and does not prove

| It does | It does not |
|---|---|
| Prove the sender holds a key the receiver accepts. | Say *which* member sent a frame: every member holds the same key, so any member can forge any frame. |
| Detect any change to a sealed frame, including clearing the `AUTH` bit. | Detect replay: a captured valid frame is still a valid frame (§Replay). |
| Let a fleet rotate keys without a flag day (§Rotation). | Protect a key once it leaks: rotate. There is no forward secrecy. |

Keys are shared by the fleet and never derived from anything in the crate:
`csfl_sync::rng` is a deterministic PRNG and must not be used to make keys.
Bring 32 bytes from a real entropy source (the nRF52 hardware RNG, for one).

Public-key signatures, which *would* name the originator, are a separate
task; §Signatures says how the wire format leaves room for them.

## Wire format

A **sealed** frame sets the `AUTH` flag and inserts a 20-byte trailer before
the CRC. An unsealed frame is byte-for-byte what it was before.

```text
offset  size  field
0       7     header          the flags byte (offset 1) has AUTH = 0x20 set
7       ...   body            unchanged
n-22    4     key_id          little-endian u32: which key to verify with
n-18    16    mac             HMAC-SHA256(key, header ‖ body ‖ key_id), first 16 bytes
n-2     2     crc16           CRC-16/CCITT-FALSE over all preceding bytes, as always
```

Flags (byte 1) after this change:

| Bit | Name | Meaning |
|---:|---|---|
| 7 | `RELAY` | unchanged |
| 6 | `INDIRECT` | unchanged (Record only) |
| 5 | `AUTH` | **new.** The frame carries `key_id \| mac`. |
| 4, 3 | — | Still reserved, must be zero. Bit 4 is earmarked for signatures. |
| 2..0 | `OP` | unchanged (Record only) |

Three properties do the work:

1. **The MAC covers the whole header, including the flags byte.** `seal` sets
   `AUTH` *before* computing the MAC, so an attacker cannot clear the bit and
   present a frame that still verifies: with the bit cleared, the hashed bytes
   differ and there is no valid frame to present.
2. **The key id is inside the MAC.** A frame sealed under key 7 cannot be
   re-labelled as key 8, even if a misconfigured fleet gives both ids the same
   key material.
3. **The trailer's position follows from the frame length**, so `parse` finds
   it without trusting any length field inside the body. A frame with `AUTH`
   set but fewer than 20 bytes of trailer is rejected as `Truncated`.

The CRC stays where it always was and still covers everything, including the
trailer. For a sealed frame the MAC subsumes it (a wrong MAC is far more likely
than a CRC collision), but keeping it means one framing rule for all frames and
lets a receiver without keys still parse a sealed frame.

### Sizes

A sealed frame is exactly 20 bytes longer than the same frame unsealed.
`wire::sealed_min_len(kind)` is `min_len(kind) + 20`, and the
`wire::sealed_*_capacity(app_bytes)` helpers answer "what fits on a link of
`app_bytes` once the trailer is paid for":

| Link | App bytes | Sealed Beacon (45 B) | Index entries | Want keys | Droplet block | Inline Record bytes |
|---|---:|:---:|---:|---:|---:|---:|
| BLE legacy advertising | 29 | no | 0 | 0 | – | – |
| BLE extended advertising (1M, Coded S=8) | 227 | yes | 12 | 24 | 128 | 181 |
| BLE GATT Coded S=8 (247 MTU) | 244 | yes | 13 | 26 | 192 | 198 |
| LoRa EU868 DR0 | 38 | no | 0 | 1 | – | – |
| LoRa EU868 DR3 | 102 | yes | 4 | 9 | 32 | 56 |
| LoRa EU868 DR5 | 209 | yes | 11 | 22 | 128 | 163 |
| LoRa US915 DR2 | 120 | yes | 5 | 11 | 64 | 74 |

(Unsealed, the same links carry 1, 13, 14, 1, 5, 12 and 6 Index entries; the
Beacon's 25 bytes fit the 29-byte legacy link unsealed and its 45 sealed bytes
do not. The table is pinned by `wire::tests::sealed_capacities_are_exact_on_every_shipped_link`.)

Two consequences worth stating plainly:

- **Authenticated mode is silent on 29-byte legacy advertising and on LoRa
  DR0.** Nothing useful fits sealed (DR0 manages a one-key Want). Use extended
  advertising, GATT or a faster LoRa data rate.
- **A 260-byte buffer** (the size used throughout the project) holds a sealed
  frame whose inner frame is at most 240 bytes. The node never asks for more
  (its budget is reduced by 20 up front, and the largest link budget is 244),
  and `wire::seal` refuses, without writing, when the buffer is too short.

### Airtime

Twenty extra bytes per frame, from the airtime model in `link.rs`:

| Link | Cost of the trailer on a full-size frame |
|---|---:|
| BLE 1M PHY | +160 µs |
| BLE Coded S=8 | +1.28 ms |
| LoRa EU868 DR5 | +26 ms (8 %) |
| LoRa EU868 DR3 | +102 ms (18 %) |
| LoRa EU868 DR0 | +655 ms (33 %) |

### Compute

The MAC is HMAC-SHA256 (RFC 2104) truncated to 128 bits, built on the crate's
own SHA-256. The frame is hashed where it lies, 64 bytes at a time; it is never
copied into a larger buffer. That is 4 SHA-256 block compressions for the
smallest frames and 7 for the largest that fits a 244-byte link, roughly
0.3–0.9 ms on a 64 MHz Cortex-M4 (`hash.rs` measures 1–2 ms per KiB, which is
16 blocks).

Stack use, measured from the emitted `thumbv7em-none-eabihf` release assembly
(`.pad` plus saved registers in each prologue): `wire::open` 240 B,
`auth::mac` 72 B, `auth::hmac` 480 B (two hasher contexts, one pad block, the
inner digest), `Sha256::finalize` 112 B, `Sha256::compress` 352 B (mostly its
256-byte block schedule). The deepest path, `open → mac → hmac → finalize →
compress`, peaks near 1.3 KiB, independent of frame length. Budget for that on
the smallest MCUs.

## Threat model

"Authenticated mode" means a node has `auth: Some(_)` (§Node integration).
The rule that makes everything below hold is one line: **in authenticated mode
the only path from a received buffer to `apply` is a successful
`wire::open`.** `wire::parse` is never used as a fallback, because `parse`
accepts unsealed frames by design (so that nodes without keys still understand
sealed ones).

### 1. Injection

Without authentication, every frame kind can be forged by anyone in range. What
a forged frame does today, and what authenticated mode does with it:

| Forged frame | Effect without authentication | Authenticated mode |
|---|---|---|
| Record | **State corruption.** Any value under any stamp; a future stamp also jumps the receiver's hybrid logical clock. | `Unauthenticated` |
| Index | Names keys the receiver lacks: fills its want set and makes it announce Wants. | `Unauthenticated` |
| Want | **Data exfiltration.** Ask for cells or objects and the holders serve them. | `Unauthenticated` |
| Droplet | Occupies decoder slots with garbage; the content hash stops it corrupting state. | `Unauthenticated` |
| Recipe | Makes receivers expand and hash a body they then discard (the tag check fails), then ask for the real one. | `Unauthenticated` |
| Beacon | Marks the receiver out of sync; it announces an Index (see below). | `Unauthenticated` |

A sealed frame built with the wrong key is rejected the same way, after the
MAC check. The receiver does no MAC work for an unknown key id: `open` looks
the id up first, so an attacker who cannot name an accepted id costs the node
a CRC and a parse.

Frames carrying the receiver's own `origin` are not special: the origin field
is inside the MAC, and `open` runs before the node's own-frame handling, so a
frame forged under the receiver's id is rejected like any other.

### 2. Bit-stripping

An attacker takes a valid sealed frame, clears `AUTH`, deletes the trailer and
recomputes the CRC-16 (which is public). The result is a well-formed frame
that `parse` accepts and that has no MAC at all. Nothing in the wire layer can
distinguish it from an honest unsealed frame, which is exactly why **mode
enforcement lives in the node, not in `open`**: `open` only ever says "this
sealed frame verifies" or "it does not" (`NotSealed` for a frame without the
bit), and the node refuses everything `open` refuses. A node that fell back to
`parse` for unsealed frames would re-open this hole.

### 3. Replay

A captured valid frame verifies forever; there is no counter or timestamp in
the trailer, because the protocol is connectionless and frames may legally be
duplicated and reordered, so no receiver could tell a replay from a late
duplicate anyway. Replay is harmless for **state**, by the merge rules:

- A replayed **Record** merges again with the same outcome. Versions only rise,
  so it can never roll a cell back: if the receiver once accepted it, its cell
  is at that version or a later one, and the merge is `Stale`.
- A replayed **Droplet** adds nothing to a decoder that already holds it.
- A replayed **Index** or **Beacon** re-adds wants the receiver still has.
- A replayed **Want** makes the receiver serve the key again.

That last point is the residual cost, and it is a cost in airtime and energy,
not in state: an attacker who captured a member's Want can replay it to make
holders re-serve an object. It is bounded by the serve set's fixed capacity
(16 entries) and by the scheduler's one-frame-per-slot pace, and the same
exposure exists for an attacker who simply *sends* Wants, which authenticated
mode removes.

### 4. Unknown key id

A trailer naming an id the receiver does not accept is rejected as
`UnknownKey` before the MAC is computed. This covers a frame from a different
fleet, a frame sealed with a key the receiver has retired, and a receiver that
has not yet been given the new key during a rotation.

### 5. Why 128 bits is enough

The MAC is HMAC-SHA256 under a 256-bit key, truncated to 16 bytes. An attacker
who guesses a tag succeeds with probability 2⁻¹²⁸ per try; the key's own 256
bits are never the weaker link. Birthday-type collisions do not help a forger
— they let an attacker find two messages with the same tag, not a tag for a
message they did not create. To reach a one-in-a-million chance an attacker
would need about 2¹⁰⁸ tries; at a thousand frames a second that is some 10²²
years, and each try is a frame the fleet can count. Truncating to 128 bits is
standard practice for HMAC-SHA256 (TLS cipher suites use 96–128 bits) and
saves 16 bytes of airtime on every frame compared with the full digest.

### 6. Key rotation

An `Auth` holds up to four accepted `(KeyId, Key)` pairs and one *active* pair.
Receivers accept any accepted id; senders seal with the active one. Rotation
is therefore three steps with no moment at which the fleet is split:

1. Add the new key everywhere. Nodes still seal with the old key; frames under
   either id are accepted.
2. Switch the active key everywhere. Old-key frames are still accepted, so a
   node that has not switched yet still converges.
3. Once nobody seals with the old key, remove it. Its frames are now
   `UnknownKey`.

Four slots allow three keys to be mid-rotation at once. Removing the active key
is refused (switch first), and re-adding an existing id with different key
material is refused, since that would silently split the fleet.

### A Beacon is only a hint

The Beacon is the cheapest frame to forge and the least damaging. A Beacon
whose `store_hash` differs from the receiver's does one thing: it marks the
receiver's index dirty, and the receiver then announces its Index — at most
one sweep every 2 s (`INDEX_MIN_GAP_MS` in `node.rs`), the same pace limit that
stops a churning store from flooding the channel. That rate limit is the
existing mitigation: forging a Beacon costs a fleet at most Index traffic, and
the Index it elicits is something a passive listener would hear anyway from
the 120 s heartbeat sweep. Authenticated mode removes even that.

## Using the API

```rust
use csfl_sync::auth::{Auth, Key, KeyId};
use csfl_sync::store::MergeOp;
use csfl_sync::wire;

let key = Key::new([0x42; 32]);                    // 32 bytes from a real RNG
let auth = Auth::new(KeyId(1), key);               // one key, active

// Sending: build as usual, then seal. Size the frame with the sealed_*
// helpers so `seal` has room: it needs len + 20 bytes of buffer.
let mut tx = [0u8; 260];
let n = wire::build_record(&mut tx, 7, 0x1000, wall, MergeOp::Or, &[1, 2], wire::TTL_DEFAULT)?;
let (id, key) = auth.active();
let n = wire::seal(&mut tx, n, id, &key)?;

// Receiving: in authenticated mode, `open` is the only way in.
match wire::open(&rx[..n], &auth) {
    Ok(opened) => { /* opened.frame is the Record; opened.key_id is KeyId(1) */ }
    Err(wire::AuthError::NotSealed) => { /* no AUTH bit: bit-stripping or a non-member */ }
    Err(wire::AuthError::UnknownKey { key_id }) => { /* id we do not accept */ }
    Err(wire::AuthError::BadMac) => { /* wrong key or a modified frame */ }
    Err(wire::AuthError::BadFrame(e)) => { /* not even a valid frame */ }
}

// Rotation
let mut ring = auth;
assert!(ring.add(KeyId(2), Key::new([0x43; 32])));   // step 1: accept the new key
assert!(ring.set_active(KeyId(2)));                  // step 2: seal with it
assert!(ring.remove(KeyId(1)));                      // step 3: retire the old one

// Inspection without keys: `parse` accepts sealed frames and skips the trailer.
let f = wire::parse(&rx[..n])?;
let sealed = f.authenticated();                      // has the AUTH bit
let id = f.key_id();                                 // Some(1) when sealed
```

A frame with `authenticated() == true` has a trailer; whether that trailer is
valid is only ever answered by `open`.

### Relays

`hop_ttl` is inside the MAC, so a relay cannot just decrement it. A node in
authenticated mode re-seals what it forwards, under its own active key
(`wire::relay_sealed`); the unauthenticated `wire::relay` refuses sealed frames
rather than emit a copy nobody could open. The relay is a fleet member and
vouches for what it forwards, which with a shared key is the strongest
statement available in any case.

## Node integration

The node gains an optional key ring and a single rule. `auth: None` is the
default and is today's behaviour, byte for byte. Validated on a copy of
`node.rs`: all existing tests plus the seven in §Node tests pass, with no
warnings.

```rust
// --- imports -----------------------------------------------------------------
use crate::auth::Auth;
use crate::wire::{self, AuthError, Frame, FrameError, Kind, TTL_DEFAULT};

// --- Ignore: new variant -------------------------------------------------------
    /// Rejected in authenticated mode: not sealed, sealed under a key id we do
    /// not accept, or with a bad MAC. Never applied.
    Unauthenticated,

// --- NodeStats: new counter ----------------------------------------------------
    /// Frames rejected in authenticated mode (not sealed, unknown key id, bad MAC).
    pub unauthenticated: u32,

// --- Node: new field, after `relay_enabled` -----------------------------------
    /// Per-frame authentication. `None` (the default) is today's behaviour:
    /// any well-formed frame is applied and nothing is sealed. `Some(_)` is
    /// **authenticated mode**: a received frame is applied only if it opens
    /// under one of the accepted keys, and a frame is sent only when it
    /// fits the link once sealed with the active key.
    pub auth: Option<Auth>,

// --- Node::new: after `relay_enabled: false,` ---------------------------------
            auth: None,

// --- handle_frame: replace the `let frame = match wire::parse(bytes) { … };` block
        let frame = match &self.auth {
            Some(auth) => match wire::open(bytes, auth) {
                // The only way to reach `apply` in authenticated mode.
                Ok(opened) => opened.frame,
                Err(AuthError::BadFrame(e)) => {
                    self.stats.parse_errors += 1;
                    return (Effect::Ignored(Ignore::BadFrame(e)), None);
                }
                // NotSealed (bit-stripping), UnknownKey, BadMac.
                Err(_) => {
                    self.stats.unauthenticated += 1;
                    return (Effect::Ignored(Ignore::Unauthenticated), None);
                }
            },
            None => match wire::parse(bytes) {
                Ok(f) => f,
                Err(e) => {
                    self.stats.parse_errors += 1;
                    return (Effect::Ignored(Ignore::BadFrame(e)), None);
                }
            },
        };
        // The own-origin handling that follows is unchanged: it runs after
        // `open`, so a frame forged under our own id is rejected like any other.

// --- maybe_relay: replace `match wire::relay(relay_out, bytes) { … }` with ----
        let relayed = match &self.auth {
            Some(auth) => {
                let (id, key) = auth.active();
                wire::relay_sealed(relay_out, bytes, id, &key)
            }
            None => wire::relay(relay_out, bytes),
        };
        if relayed.is_some() {
            self.stats.relays += 1;
        }
        relayed

// --- next_frame: replace `let budget = link.app_bytes as usize;` with --------
        // Authenticated mode pays the 20-byte trailer up front, so every fit
        // check below sizes the *inner* frame and `seal` can never push a frame
        // past the link budget. On a 29-byte link nothing fits sealed.
        let budget = match &self.auth {
            Some(_) => wire::sealed_inner_budget(link.app_bytes as usize),
            None => link.app_bytes as usize,
        };

// --- next_frame: the six `return self.note(…)` sites pass `out` --------------
        return self.note(out, r);                                                    // serve
        return self.note(out, (len, Sent::Want { keys: n }));                        // want
        return self.note(out, (len, Sent::Index { entries: written }));              // index
        return self.note(out, (n, Sent::Record { key, indirect }));                  // record
        return self.note(out, (n, what));                                            // droplet
        return self.note(out, (n, Sent::Beacon));                                    // beacon

// --- note: seal before counting -----------------------------------------------
    fn note(&mut self, out: &mut [u8], r: (usize, Sent)) -> (usize, Sent) {
        let (mut n, what) = r;
        if n > 0 {
            if let Some(auth) = &self.auth {
                let (id, key) = auth.active();
                // Sized against the reduced budget above, so this cannot fail
                // on the air budget; it can only fail if `out` is shorter
                // than `link.app_bytes`.
                match wire::seal(out, n, id, &key) {
                    Ok(sealed) => n = sealed,
                    Err(_) => return (0, Sent::Nothing),
                }
            }
            // … existing counters, with `n` now the sealed length …

// --- build_cell_frame: two fit guards the reduced budget needs ----------------
    if indirect {
        if budget < wire::min_len(Kind::Record) + 8 {
            return None;
        }
        // … unchanged …
    }
    if budget < wire::min_len(Kind::Record) || value.len() > wire::record_capacity(budget) {
        return None;
    }
```

Design notes on the integration:

- **Why reduce the budget instead of checking the sealed length afterwards.**
  Building a frame mutates scheduler state (a serve slot is consumed, a want is
  marked announced, a droplet id advances). Discovering *after* the build that
  the sealed frame does not fit would burn that state for nothing. Subtracting
  the trailer from `budget` first makes every existing fit check —
  `record_capacity`, `index_capacity`, `want_capacity`, `link_block_size`, the
  Beacon floor — size the inner frame, so `seal` is then infallible on the air
  budget, and a kind that does not fit is simply not built. The slot falls
  through to the next kind and ends in `Sent::Nothing`, exactly as today when
  nothing fits.
- **The two guards in `build_cell_frame`** close gaps the smaller budget
  exposes (and that exist today for very small links): an indirect Record was
  never checked against the budget, and a zero-length inline Record could be
  built on a budget below 26 bytes.
- **`Sent` is unchanged.** A frame suppressed because it does not fit sealed
  is reported as `Sent::Nothing`, whose contract already reads "nothing was
  due, or nothing fit the link budget".

## Node tests

These seven tests were run against the integration above (on a copy of
`node.rs`, which this task did not own). They belong in `node.rs`.

```rust
#[cfg(test)]
mod authenticated {
    use super::*;
    use crate::auth::{Auth, Key, KeyId};
    use crate::fountain::DecoderPool;
    use crate::link::{BLE_EXT_ADV, BLE_GATT_LR, BLE_LEGACY_ADV, LORA_EU868_DR3};

    type Pool = DecoderPool<64, 1, 192, 4>;
    type N = Node<32, 64, 4, 4096, 64>;
    const K1: Key = Key::new([0x11; 32]);
    const K2: Key = Key::new([0x22; 32]);

    fn configured(id: u32, ms: u64) -> N {
        let mut n = N::new(id, ms);
        n.auth = Some(Auth::new(KeyId(1), K1));
        n
    }

    /// Every frame `a` sends is sealed, opens at `b`, and the stores converge.
    #[test]
    fn two_authenticated_nodes_converge() {
        let (mut a, mut b) = (configured(1, 0), configured(2, 0));
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        for k in 1..=10u64 {
            a.write(k, MergeOp::Or, &[k as u8; 4], 10).unwrap();
        }
        b.write(3, MergeOp::Or, &[0b1000_0000], 11).unwrap();
        let tag = a.write_big(0x77, &(0..600).map(|i| (i % 251) as u8).collect::<std::vec::Vec<_>>(), 5).unwrap();
        let (mut buf, mut rel) = ([0u8; 300], [0u8; 300]);
        let mut sealed = 0;
        for i in 0..600u64 {
            let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, i);
            if n > 0 {
                assert!(wire::parse(&buf[..n]).unwrap().authenticated(), "a must only send sealed frames");
                sealed += 1;
                b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut rel, i);
            }
            let (n, _) = b.next_frame(&mut buf, &BLE_EXT_ADV, i);
            if n > 0 {
                assert!(wire::parse(&buf[..n]).unwrap().authenticated());
                a.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut rel, i);
            }
        }
        assert!(sealed > 20);
        assert_eq!(b.objects.get(tag.0), Some(&a.objects.get(tag.0).unwrap()[..]));
        assert_eq!(a.store_hash(), b.store_hash());
        assert_eq!((a.stats.unauthenticated, b.stats.unauthenticated), (0, 0));
    }

    /// (1) Injection: no unsealed or wrongly sealed frame of any kind is applied.
    #[test]
    fn injected_frames_are_ignored() {
        let mut victim = configured(1, 100);
        let mut pool = Pool::new();
        let tag = victim.put_object(&[9u8; 40]).unwrap();
        let wall = (victim.clock.wall + 1) << 16;
        let mut frames: std::vec::Vec<(Kind, [u8; 300], usize)> = std::vec::Vec::new();
        let mut buf = [0u8; 300];
        let n = wire::build_record(&mut buf, 99, 5, wall, MergeOp::LastWriterWins, b"pwned", TTL_DEFAULT).unwrap();
        frames.push((Kind::Record, buf, n));
        let mut buf = [0u8; 300];
        let n = wire::build_droplet(&mut buf, 99, 0xABCD, 0, 64, 32, &[0; 32], TTL_DEFAULT).unwrap();
        frames.push((Kind::Droplet, buf, n));
        let mut buf = [0u8; 300];
        let n = wire::build_index(&mut buf, 99, &[(5, wall), (0xABCD, 0)], TTL_DEFAULT).unwrap().0;
        frames.push((Kind::Index, buf, n));
        let mut buf = [0u8; 300];
        let n = wire::build_want(&mut buf, 99, &[tag.0], TTL_DEFAULT).unwrap().0;
        frames.push((Kind::Want, buf, n));
        let mut buf = [0u8; 300];
        let n = wire::build_beacon(&mut buf, 99, 1, 0).unwrap();
        frames.push((Kind::Beacon, buf, n));

        let mut wrong = [0u8; 300];
        for (kind, buf, n) in &frames {
            // Unsealed.
            let (eff, relayed) = victim.handle_frame(&buf[..*n], RxMeta::GOOD, &mut pool, &mut [0; 300], 100);
            assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated), "{kind:?}");
            assert!(relayed.is_none());
            // Sealed under a key the attacker does not hold.
            wrong[..*n].copy_from_slice(&buf[..*n]);
            let m = wire::seal(&mut wrong, *n, KeyId(1), &K2).unwrap();
            let (eff, relayed) = victim.handle_frame(&wrong[..m], RxMeta::GOOD, &mut pool, &mut [0; 300], 100);
            assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated), "{kind:?} sealed with wrong key");
            assert!(relayed.is_none());
        }
        assert!(victim.cells.get(5).is_none(), "injected record must not be applied");
        assert!(!victim.wants(0xABCD), "injected index must not add a want");
        assert_eq!(victim.serve_len(), 0, "injected want must not queue a serve");
        assert_eq!(victim.stats.want_added, 0);
        assert_eq!(victim.stats.out_of_sync_beacons, 0, "injected beacon must not dirty the index");
        assert_eq!(victim.stats.unauthenticated, 10);
        assert_eq!(victim.stats.parse_errors, 0);
        assert!(victim.objects.contains(tag.0));
        // An injected frame under our own id is treated the same way.
        let mut buf = [0u8; 300];
        let n = wire::build_record(&mut buf, 1, 7, wall + 10, MergeOp::LastWriterWins, b"own", TTL_DEFAULT).unwrap();
        let (eff, _) = victim.handle_frame(&buf[..n], RxMeta::GOOD, &mut pool, &mut [0; 300], 100);
        assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated));
        assert!(victim.cells.get(7).is_none());
    }

    /// (2) Bit-stripping: a valid sealed frame with AUTH cleared and the CRC
    /// fixed parses fine, and is still ignored.
    #[test]
    fn bit_stripped_frames_are_ignored() {
        let mut a = configured(1, 0);
        let mut b = configured(2, 0);
        let (mut pa, mut pb) = (Pool::new(), Pool::new());
        a.write(1, MergeOp::LastWriterWins, b"hello", 1).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        assert!(wire::parse(&buf[..n]).unwrap().authenticated());
        let inner = n - wire::AUTH_TRAILER_LEN;
        buf[1] &= !wire::flags::AUTH;
        let crc = crate::crc::crc16(&buf[..inner - 2]);
        buf[inner - 2..inner].copy_from_slice(&crc.to_le_bytes());
        assert!(!wire::parse(&buf[..inner]).unwrap().authenticated());
        let (eff, _) = b.handle_frame(&buf[..inner], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated));
        assert!(b.cells.get(1).is_none());
        // Sealed, it is applied.
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::CellApplied(1));
    }

    /// (4) A frame under a key id the node does not accept is ignored; adding
    /// the id (rotation step 1) makes the same bytes acceptable.
    #[test]
    fn unknown_key_id_is_ignored_until_added() {
        let mut a = configured(1, 0);
        let mut b = configured(2, 0);
        let mut pb = Pool::new();
        let ring = a.auth.as_mut().unwrap();
        assert!(ring.add(KeyId(2), K2));
        assert!(ring.set_active(KeyId(2)));
        a.write(1, MergeOp::LastWriterWins, b"hello", 1).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        assert_eq!(wire::parse(&buf[..n]).unwrap().key_id(), Some(2));
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated));
        b.auth.as_mut().unwrap().add(KeyId(2), K2);
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::CellApplied(1));
    }

    /// Fit: a 29-byte link is silent in authenticated mode; larger links send
    /// only frames that fit sealed.
    #[test]
    fn frames_that_do_not_fit_sealed_are_not_sent() {
        let mut a = configured(1, 0);
        a.write(1, MergeOp::LastWriterWins, b"hi", 1).unwrap();
        let mut buf = [0u8; 300];
        for i in 0..400 {
            let (n, what) = a.next_frame(&mut buf, &BLE_LEGACY_ADV, i);
            assert_eq!(n, 0, "nothing fits a 29-byte link sealed: {what:?}");
        }
        for link in [&BLE_EXT_ADV, &BLE_GATT_LR, &LORA_EU868_DR3] {
            let mut a = configured(1, 0);
            a.write(1, MergeOp::Max, &[1, 2, 3], 1).unwrap();
            let tag = a.put_object(&[5u8; 300]).unwrap();
            let mut beacons = 0;
            for i in 0..300 {
                let (n, what) = a.next_frame(&mut buf, link, i);
                if n == 0 {
                    continue;
                }
                assert!(n <= link.app_bytes as usize, "{:?} {} > {} on {}", what, n, link.app_bytes, link.name);
                assert!(wire::parse(&buf[..n]).unwrap().authenticated(), "{what:?}");
                assert!(wire::open(&buf[..n], &Auth::new(KeyId(1), K1)).is_ok(), "{what:?}");
                if what == Sent::Beacon {
                    beacons += 1;
                }
                if let Sent::Droplet { tag: t, .. } = what {
                    assert_eq!(t, tag);
                }
            }
            assert!(beacons >= 1, "{} carries a sealed Beacon", link.name);
        }
    }

    /// Relays re-seal under their own key.
    #[test]
    fn relay_reseals() {
        let mut a = configured(1, 0);
        let mut b = configured(2, 0);
        let mut c = configured(3, 0);
        b.relay_enabled = true;
        let ring = b.auth.as_mut().unwrap();
        assert!(ring.add(KeyId(2), K2));
        assert!(ring.set_active(KeyId(2)));
        let (mut pa, mut pc) = (Pool::new(), Pool::new());
        a.write(1, MergeOp::LastWriterWins, b"x", 1).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        let mut relay = [0u8; 64];
        let (eff, r) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pa, &mut relay, 2);
        assert_eq!(eff, Effect::CellApplied(1));
        let r = r.expect("b relays");
        let f = wire::parse(&relay[..r]).unwrap();
        assert_eq!((f.authenticated(), f.key_id(), f.hop_ttl()), (true, Some(2), TTL_DEFAULT - 1));
        // c holds only key 1: the relayed copy is rejected until it accepts 2.
        let (eff, _) = c.handle_frame(&relay[..r], RxMeta::GOOD, &mut pc, &mut [0; 64], 2);
        assert_eq!(eff, Effect::Ignored(Ignore::Unauthenticated));
        c.auth.as_mut().unwrap().add(KeyId(2), K2);
        let (eff, _) = c.handle_frame(&relay[..r], RxMeta::GOOD, &mut pc, &mut [0; 64], 2);
        assert_eq!(eff, Effect::CellApplied(1));
        assert_eq!(b.stats.relays, 1);
    }

    /// Without authentication nothing changes: no frame is sealed and every
    /// well-formed frame (sealed or not) is applied.
    #[test]
    fn unauthenticated_nodes_behave_as_before() {
        let mut a = N::new(1, 0);
        let mut b = N::new(2, 0);
        let mut pb = Pool::new();
        a.write(1, MergeOp::LastWriterWins, b"hello", 1).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = a.next_frame(&mut buf, &BLE_EXT_ADV, 1);
        assert!(!wire::parse(&buf[..n]).unwrap().authenticated());
        let (eff, _) = b.handle_frame(&buf[..n], RxMeta::GOOD, &mut pb, &mut [0; 64], 2);
        assert_eq!(eff, Effect::CellApplied(1));
    }
}
```

## Signatures: the extension point

Flag bit 4 stays reserved for a future `SIGNED` bit. Because `parse` rejects
reserved bits today, current nodes drop a signed frame instead of misparsing
it, which keeps the format extensible. The intended shape:

```text
header | body | key_id(4) | mac(16) | signer_id(4) | sig_len(1) | sig[sig_len] | crc16(2)
        AUTH set, SIGNED set
```

- `AUTH` stays set and the MAC trailer is unchanged, so the MAC path above
  keeps working verbatim; the signature is appended after it.
- The signature covers every byte before it, *with `hop_ttl` masked to zero*.
  Masking is what lets an originator's signature survive relays — a relay
  changes `hop_ttl` and nothing else — which is the point of signatures: relays
  and other members can no longer forge a frame. Covering the MAC as well binds
  the two together.
- `sig_len` is one byte because signature length depends on the algorithm
  (Ed25519 64 B, ECDSA P-256 64 B compact, DER a little more); fixing one
  algorithm per protocol version would save the byte.
- Receivers hold public keys per `signer_id` and verify in constant time only
  after a cheap MAC check, so non-members still cost nothing.
- `parse` would gain a `signer_id()` accessor next to `key_id()` and a floor
  of `sealed_min_len(kind) + 5` when `SIGNED` is set.

A trailer-type discriminator in the two reserved bits was considered and set
aside: a flag bit reads more clearly on a logic analyser and keeps `AUTH`
frames, which are the common case, at 20 bytes.

## Related documents

- `docs/PROTOCOL.md` — the flags table (bit 5 is now `AUTH`; bits 4 and 3
  remain reserved) and the "Security" section describe version 1 before this
  change and should be updated alongside it.
- `README.md` — "What this crate deliberately does not do" lists
  authentication as missing; with this module the remaining honest statement is
  "authentication is opt-in and symmetric: any member can forge a frame".
