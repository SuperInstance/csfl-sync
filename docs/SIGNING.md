# Signing: Ed25519 without dependencies

Status: **implemented and tested, not yet wired into the node.** This document
describes the `signing` feature of `csfl-sync`, what it guarantees, what it
costs, and how a signed trailer would sit next to the planned MAC trailer. It
does not change `wire.rs`.

## Why signatures, not just a MAC

Version 1 of the protocol has no authentication by default: the CRC-16 filters corruption
and the SHA-256 tag proves content integrity, but nobody can prove *who* wrote
a cell or an object. The README suggests "a signature or MAC". The two are not
equivalent for this fleet:

* A **MAC** shares one key among all nodes. Any member can forge a frame *as
  any other member*, and a node that leaves the fleet keeps the key.
* A **signature** gives every node its own private key. Only the originator can
  sign as itself; relays and bridges verify with a public key and never hold a
  secret. Compromising one node forges that node's frames, not everyone's.

The price is size (64 bytes per signature) and CPU (a scalar multiplication per
sign or verify). Both are measured below.

## API

Enable with `cargo build --features signing`. The core stays `no_std` and
dependency-free; nothing is allocated.

```rust
use csfl_sync::ed25519::{self, SecretKey, VerifyingKey};

let sk = SecretKey(seed);                        // 32 bytes from a CSPRNG
let vk = VerifyingKey::from(&sk);                // 32 bytes, publish it
let sig = ed25519::sign(&sk, frame_bytes);       // 64 bytes, R || S
assert!(ed25519::verify(&vk, frame_bytes, &sig).is_ok());

// Convenience methods with the same behaviour:
let sig = sk.sign(frame_bytes);
let ok = vk.verify(frame_bytes, &sig);           // Result<(), SignError>
```

| Item | Meaning |
|---|---|
| `SecretKey([u8; 32])` | The seed. `Debug` prints `SecretKey(<32 redacted bytes>)`. |
| `VerifyingKey([u8; 32])` | Canonical encoding of `[s]B`. `From<&SecretKey>`. |
| `sign(&SecretKey, &[u8]) -> [u8; 64]` | Deterministic RFC 8032 signature. |
| `verify(&VerifyingKey, &[u8], &[u8; 64]) -> Result<(), SignError>` | Strict verification. |
| `SignError::{InvalidKey, InvalidR, ScalarNotReduced, Mismatch}` | Why a signature was rejected (public information only). |
| `csfl_sync::sha512::{Sha512, sha512}` | SHA-512 with the same streaming API as `Sha256`. |

Signing is deterministic: the nonce is `SHA-512(prefix || message)`, so a node
needs no entropy or RNG at signing time and cannot reuse a nonce by accident.
There is deliberately **no key generator**: the crate's `rng` module is a fast
non-cryptographic generator and must not produce keys. Use a hardware RNG.

### Strict verification

`verify` rejects everything the RFC's equation alone would let through:

* `S >= L`. `[S+L]B = [S]B`, so `S + L` is a second valid encoding of the same
  signature (malleability). The tests build exactly this and check it is
  rejected with `ScalarNotReduced`.
* Non-canonical `R` or verifying key (`y >= p`, or `x = 0` with the sign bit
  set). The tests include a signature whose `R` is the identity encoded as
  `y = 1 + p`: a verifier that reduced `y` mod `p` would accept it.
* Points not on the curve.

The equation checked is the cofactor-less `[S]B = R + [k]A`, evaluated as
`[S]B + [k](-A) = R` in one joint double-and-add. It accepts every honest
signature.

## Constant-time: what is and is not

**Branch-free on secrets.** No branch, memory index, loop count or table
lookup in signing depends on secret data:

* Scalar multiplication is a fixed 256-step double-and-add; every step
  computes *both* `acc` and `acc + B` and picks one with a bit mask
  (`Fe::select`), so the sequence of operations is the same for every scalar.
* Field and scalar arithmetic is a fixed sequence of `u64`/`u128` operations
  with masked selections; reduction mod `L` performs a fixed number of
  conditional subtractions.
* The only array indexing by a secret-derived value would be a limb index
  computed from a secret; none exists. `U256::bit` is indexed by the loop
  counter only.

**Not guaranteed:**

* The generated machine code was not audited for data-dependent timing. On a
  32-bit target the compiler lowers 128-bit arithmetic to helper calls whose
  timing was not inspected. Treat this as "no obvious data-dependent branch",
  not as a certified constant-time implementation.
* `SecretKey` is not zeroised on drop (a guaranteed wipe needs `unsafe`).
  Zero the seed yourself after use if the threat model requires it.
* Verification and point decoding branch freely: all of their inputs are
  public.

## Cost

### Host (x86-64, `--release`, median of 7 runs; `cargo test --features signing -- --nocapture`)

| Operation | Field multiplications | Time |
|---|---:|---:|
| `VerifyingKey::from(&sk)` (one scalar multiplication) | ~4.4k | 84 us |
| `sign` (two scalar multiplications: the key and `R`) | ~8.7k | 171 us |
| `verify` (joint double-and-add, one decode) | ~7.0k | 138 us |
| `sha512` | | 2.9 us/KiB |

Half of signing is re-deriving the public key. A node that caches its
`VerifyingKey` could halve it; the API stays minimal for now.

### Cortex-M4F, 64 MHz (estimate, not measured)

No Cortex-M4 hardware or emulator was available. The estimate multiplies the
operation counts above by an assumed **~800 cycles per field multiplication**
(25 64x64 products, each four 32x32 multiplies with shifts and adds, plus
128-bit accumulation and carries) and ~13k cycles per SHA-512 block:

| Operation | Estimate |
|---|---:|
| key derivation | ~55 ms |
| `sign` | ~110 ms (allow 80-170) |
| `verify` | ~90 ms (allow 70-140) |
| SHA-512 | ~1 ms/KiB |

Expect the low end with `opt-level = 3` and the high end with `opt-level = "s"`
(rolled loops, see below). Treat these as +/-50 % until measured on hardware.

### Code size (`thumbv7em-none-eabihf`)

A minimal `no_std` binary (`panic = "abort"`, LTO, `codegen-units = 1`) that
calls `sha256`, `crc16`, `build_beacon` and `parse`, with the modules added one
at a time. Flash is `.text + .rodata + .ARM.exidx`; `.data` is empty and
`.bss` does not change.

| Build profile | Core only | + SHA-512 reachable | + signing reachable | SHA-512 | Ed25519 |
|---|---:|---:|---:|---:|---:|
| `opt-level = 3`, LTO | 2,960 B | 6,754 B | 30,496 B | 3.7 KiB | 23.2 KiB |
| `opt-level = "s"`, LTO | 2,616 B | 4,830 B | 12,916 B | 2.2 KiB | 7.9 KiB |
| Cargo default `release` (`opt-level = 3`, no LTO) | 9,008 B | 12,352 B | 35,808 B | 3.3 KiB | 22.9 KiB |

Conclusions:

* The module costs well over ~4 KiB in every configuration, so **it is gated
  behind the `signing` cargo feature, off by default.** A build without the
  feature is byte-for-byte the size it was.
* On a size-constrained MCU build with `opt-level = "s"`: Ed25519 then costs
  about 8 KiB and SHA-512 about 2 KiB. At `opt-level = 3` LLVM fully unrolls
  the 25-product field multiplication (one `Fe::mul` grows from 0.5 KiB to
  6.5 KiB) and the module costs about 27 KiB. `#[inline(never)]` on the field
  primitives does not help (the growth is inside the functions) and costs
  14-25 % speed on the host, so the code carries no such annotations.
* A precomputed base-point table was not added: a 4-bit window table is
  about 1.4 KiB of `rodata` for roughly 35 % faster signing, which is not
  "cheap in code size" at this budget.

## Wire sketch: a signed trailer next to the MAC trailer

Design only. `wire.rs` is unchanged.

```
offset  size  field
0       1     version (high nibble) | kind (low nibble)
1       1     flags   (bit7 RELAY, bit6 INDIRECT, bit5 SIGNED, bit4 MACED,
                         bits 2..0 MergeOp on Record)
2       1     hop_ttl (0 = do not relay)
3       4     origin
...     ...   kind-specific body
n-s-m-2 64    sig     (present iff SIGNED; covers the signed payload below)
n-m-2   8     mac     (present iff MACED; covers every byte before it)
n-2     2     crc16   (CRC-16/CCITT-FALSE over all preceding bytes)
```

Bits 5 and 4 of the flags byte are reserved today, so this needs no header
change. The two trailers are independent: a frame can carry either, both or
neither, and the CRC stays last.

**What each trailer covers.**

* `sig` covers a canonical transcription of the fields a relay never changes,
  not the raw frame: `kind || origin_le32 || op || key_le64 || wall_le64 ||
  len || value`. `hop_ttl` and the trailers are excluded, so `relay()` keeps
  working unchanged (decrement `hop_ttl`, fix the CRC).
* `mac` covers all preceding bytes, header flags included, so an outsider can
  neither strip a signature nor add one to a MAC-only frame without breaking
  the MAC.

**Order.** `body | sig | mac | crc`. The MAC sits after the signature so that it
binds the signature to the frame. A bridge between two fleets re-computes the
MAC per link (fleet keys differ) but never re-signs: signatures survive
bridges, MACs are per fleet.

**Which frames.** Sign Records only (inline and indirect). A Record *is* the
originated state; a Beacon, Index or Want only describes current state and
triggers repair traffic, so signing them would cost a signature per frame for
no security gain. They can be MACed cheaply if outsider traffic is a concern.

**Objects.** Do not sign Droplets: a 64-byte signature on every 24 + block
frame would more than double the overhead, and Droplets are already
content-addressed. The binding is the indirect Record. Today its value is the
8-byte object tag; a signed indirect Record should carry the full 32-byte
SHA-256 of the body instead (the tag is its first 8 bytes), and the receiver
checks `sha256(body) == digest` after reassembly. The signature then covers
the whole object through that Record. Droplet frames keep the 8-byte tag.

**Keys.** A verifier needs `A` for `origin` before it can check a signature.
The simplest scheme is commissioning-time provisioning: every node stores the
fleet's verifying keys (32 bytes each, 2 KiB for 64 nodes) and looks the key
up by `origin`. A gossiped key announcement is possible but needs a trust
root (a fleet key signing `origin || key`), which is a separate design.

**Verification budget.** On a Cortex-M4 a verify is around 100 ms, so it must
be budgeted like airtime: verify a Record only when it would change state
(after the CRC, length and lattice checks), remember verified
`(origin, key, wall)` triples or signature tags the same way relay dedup
remembers frame hashes, and let relays skip verification (they only re-emit;
they may verify to avoid amplifying forgeries).

**Link budgets.** A signed Record is 90 + len bytes on the air. That fits BLE
extended advertising (227 bytes) and needs len <= 12 on LoRa EU868 DR3
(102 bytes). No signed Record fits LoRa DR0 (38 bytes); use the MAC mode there,
or send the signature in a companion frame bound by the Record's key and
wall, which is still to be designed.

## Reproducing the test vectors

Every constant and vector in `sha512.rs` and `ed25519.rs` was computed by the
independent Python reference below and asserted in Rust:

* SHA-512 round constants are `icbrt(p << 192) mod 2^64` for the first 80
  primes, and the initial state `isqrt(p << 128) mod 2^64` for the first 8,
  all with integer arithmetic (no floating point). The Rust tests recompute
  them from the primes by the same definition.
* A pure-Python SHA-512 built from those constants matches `hashlib` for the
  empty string, `abc`, the 56- and 112-byte FIPS messages, one million `a`s
  and every length from 0 to 129. The Rust tests assert the `hashlib`
  digests.
* The Ed25519 reference uses affine coordinates and `pow(x, p - 2, p)`
  inverses, so it shares no code or formula with the Rust implementation
  (extended coordinates, addition-chain inversion). It reproduces RFC 8032
  section 7.1 TEST 1-3 exactly, and generated six more vectors with 0, 1, 32,
  121, 517 and 1023-byte messages.

The script prints the vectors the tests assert. Run it with
`python3 gen_signing_vectors.py`.

(the generator lives in )
