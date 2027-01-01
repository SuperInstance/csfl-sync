//! Ed25519 signatures (RFC 8032), dependency-free.
//!
//! A future "signed" mode will let each node sign the frames it originates.
//! A shared MAC key cannot do that: every member of the fleet holds the same
//! key, so any member can forge a frame *as any other member*. A public-key
//! signature binds a frame to one originator's private key, and anyone who
//! holds the 32-byte verifying key can check it — relays and bridges included,
//! without ever holding a secret.
//!
//! ```ignore
//! let sk = ed25519::SecretKey(seed);                  // 32 bytes from a CSPRNG
//! let vk = ed25519::VerifyingKey::from(&sk);          // 32 bytes, published
//! let sig = ed25519::sign(&sk, frame);                // 64 bytes
//! assert!(ed25519::verify(&vk, frame, &sig).is_ok());
//! ```
//!
//! # What is and is not constant-time
//!
//! Signing derives everything from the seed with SHA-512, and the scalar
//! multiplication is a fixed 256-step double-and-add in which **every step
//! computes both `acc` and `acc + B` and selects one with a bit mask**. No
//! branch, memory index or loop count depends on secret data, and the scalar
//! arithmetic mod L is branch-free as well (a fixed number of conditional
//! subtractions and masked selections). Verification handles public data only
//! and is allowed to branch on it.
//!
//! This is *not* a formally verified constant-time implementation:
//!
//! * The generated machine code has not been audited for data-dependent
//!   timing; the compiler may for instance lower 128-bit arithmetic on a
//!   32-bit target to calls whose timing was not inspected here.
//! * [`SecretKey`] is **not zeroised** when dropped; a guaranteed wipe would
//!   need `unsafe`, which this crate avoids.
//! * Key generation is the caller's job: use 32 bytes from a hardware RNG or
//!   another cryptographically secure source. The crate's [`crate::rng`] is a
//!   fast *non-cryptographic* generator and must not be used for keys.
//!
//! # Cost
//!
//! Signing is two scalar multiplications — one for the public key, one for
//! `R` — about 8.2k field multiplications in all; verification is a single
//! joint double-and-add (about 6.4k) plus one point decoding. Measured host
//! times are ~170 us to sign and ~140 us to verify; `docs/SIGNING.md` has the
//! numbers, a Cortex-M4 estimate and the code size.
//!
//! # Rejections beyond the RFC equation
//!
//! Verification rejects signatures a lax implementation would accept: `S >= L`
//! (the malleability `S -> S + L`), non-canonical `R` or verifying-key
//! encodings (`y >= p`, or `x = 0` with the sign bit set) and points that are
//! not on the curve. The equation checked is the cofactor-less form
//! `[S]B = R + [k]A`, which accepts every honest signature.

use crate::sha512::{sha512, Sha512};

// ---------------------------------------------------------------------------
// Field arithmetic mod p = 2^255 - 19
// ---------------------------------------------------------------------------

const MASK51: u64 = (1 << 51) - 1;

/// An element of GF(2^255 - 19) as five 51-bit limbs, little-endian:
/// `value = sum(limb[i] * 2^(51 i))`.
///
/// Invariant: after every operation limbs 0, 2, 3 and 4 are below `2^51` and
/// limb 1 is below `2^51 + 2^15`, so the represented integer is below
/// `2^255 + 2^67` and a single conditional subtraction canonicalises it.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    /// Propagate carries. Limb `i` keeps its low 51 bits and passes the rest
    /// to limb `i + 1`; limb 4's overflow is multiplied by 19 (because
    /// `2^255 = 19 (mod p)`) and folded into limb 0.
    fn carry(mut t: [u128; 5]) -> Fe {
        let mut r = [0u64; 5];
        for k in 0..4 {
            t[k + 1] += t[k] >> 51;
            r[k] = (t[k] & MASK51 as u128) as u64;
        }
        r[4] = (t[4] & MASK51 as u128) as u64;
        t[0] = (t[0] & MASK51 as u128) + (t[4] >> 51) * 19;
        r[0] = (t[0] & MASK51 as u128) as u64;
        r[1] += (t[0] >> 51) as u64;
        Fe(r)
    }

    /// Schoolbook product. Terms with `i + j >= 5` lie at or above `2^255`
    /// and are folded down with a factor of 19.
    fn mul(a: &Fe, b: &Fe) -> Fe {
        let mut t = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                let k = (i + j) % 5;
                let f: u128 = if i + j < 5 { 1 } else { 19 };
                t[k] += a.0[i] as u128 * b.0[j] as u128 * f;
            }
        }
        Fe::carry(t)
    }

    /// Same as [`Fe::mul`] `(a, a)`, with the off-diagonal terms doubled so
    /// only 15 products are needed.
    fn square(a: &Fe) -> Fe {
        let mut t = [0u128; 5];
        for i in 0..5 {
            let k = (2 * i) % 5;
            let f: u128 = if 2 * i < 5 { 1 } else { 19 };
            t[k] += a.0[i] as u128 * a.0[i] as u128 * f;
            for j in (i + 1)..5 {
                let k = (i + j) % 5;
                let f: u128 = if i + j < 5 { 2 } else { 38 };
                t[k] += a.0[i] as u128 * a.0[j] as u128 * f;
            }
        }
        Fe::carry(t)
    }

    fn add(a: &Fe, b: &Fe) -> Fe {
        Fe::carry([
            a.0[0] as u128 + b.0[0] as u128,
            a.0[1] as u128 + b.0[1] as u128,
            a.0[2] as u128 + b.0[2] as u128,
            a.0[3] as u128 + b.0[3] as u128,
            a.0[4] as u128 + b.0[4] as u128,
        ])
    }

    /// `a - b`, computed as `a + 4p - b` so that every limb stays non-negative.
    fn sub(a: &Fe, b: &Fe) -> Fe {
        // 4p limb-wise: 4 * (2^51 - 19) in limb 0, 4 * (2^51 - 1) in the others.
        const FOUR_P: [u64; 5] = [
            (1 << 53) - 76,
            (1 << 53) - 4,
            (1 << 53) - 4,
            (1 << 53) - 4,
            (1 << 53) - 4,
        ];
        Fe::carry([
            a.0[0] as u128 + FOUR_P[0] as u128 - b.0[0] as u128,
            a.0[1] as u128 + FOUR_P[1] as u128 - b.0[1] as u128,
            a.0[2] as u128 + FOUR_P[2] as u128 - b.0[2] as u128,
            a.0[3] as u128 + FOUR_P[3] as u128 - b.0[3] as u128,
            a.0[4] as u128 + FOUR_P[4] as u128 - b.0[4] as u128,
        ])
    }

    fn neg(a: &Fe) -> Fe {
        Fe::sub(&Fe::ZERO, a)
    }

    /// `a` if `choice == 1`, else `b`. `choice` must be 0 or 1. Bit-masked.
    fn select(a: &Fe, b: &Fe, choice: u64) -> Fe {
        let mask = 0u64.wrapping_sub(choice);
        let mut r = [0u64; 5];
        for k in 0..5 {
            r[k] = b.0[k] ^ ((a.0[k] ^ b.0[k]) & mask);
        }
        Fe(r)
    }

    /// The unique representative below `p`.
    fn reduce(&self) -> Fe {
        let mut f = Fe::carry(self.0.map(u128::from));
        // q = floor((x + 19) / 2^255): exactly 1 when x >= p, since x < 2^256.
        let mut q = (f.0[0] + 19) >> 51;
        q = (f.0[1] + q) >> 51;
        q = (f.0[2] + q) >> 51;
        q = (f.0[3] + q) >> 51;
        q = (f.0[4] + q) >> 51;
        // x - p = x + 19 - 2^255 (mod p): add 19q, then drop limb 4's overflow,
        // which is worth exactly 2^255 when q = 1.
        f.0[0] += 19 * q;
        for k in 0..4 {
            f.0[k + 1] += f.0[k] >> 51;
            f.0[k] &= MASK51;
        }
        f.0[4] &= MASK51;
        f
    }

    /// `self^((p - 5) / 8) = self^(2^252 - 3)`: 251 squarings, 11 products.
    fn pow_p58(&self) -> Fe {
        fn pow2k(x: &Fe, k: usize) -> Fe {
            let mut y = *x;
            for _ in 0..k {
                y = Fe::square(&y);
            }
            y
        }
        let z = *self;
        let z2 = Fe::square(&z); // 2
        let z8 = pow2k(&z2, 2); // 8
        let z9 = Fe::mul(&z8, &z); // 9
        let z11 = Fe::mul(&z9, &z2); // 11
        let z31 = Fe::mul(&Fe::square(&z11), &z9); // 22 + 9 = 2^5 - 1
        let m10 = Fe::mul(&pow2k(&z31, 5), &z31); // 2^5 * (2^5 - 1) + (2^5 - 1) = 2^10 - 1
        let m20 = Fe::mul(&pow2k(&m10, 10), &m10); // 2^20 - 1
        let m40 = Fe::mul(&pow2k(&m20, 20), &m20); // 2^40 - 1
        let m50 = Fe::mul(&pow2k(&m40, 10), &m10); // 2^10 * (2^40 - 1) + (2^10 - 1) = 2^50 - 1
        let m100 = Fe::mul(&pow2k(&m50, 50), &m50); // 2^100 - 1
        let m200 = Fe::mul(&pow2k(&m100, 100), &m100); // 2^200 - 1
        let m250 = Fe::mul(&pow2k(&m200, 50), &m50); // 2^50 * (2^200 - 1) + (2^50 - 1) = 2^250 - 1
                                                     // 2^252 - 3 = 4 * (2^250 - 1) + 1
        Fe::mul(&pow2k(&m250, 2), &z)
    }

    /// Multiplicative inverse `self^(p - 2)`. Zero maps to zero.
    fn invert(&self) -> Fe {
        // p - 2 = 8 * (2^252 - 3) + 3
        let y = self.pow_p58();
        let y = Fe::square(&Fe::square(&Fe::square(&y)));
        let y = Fe::mul(&y, self);
        Fe::mul(&Fe::mul(&y, self), self)
    }

    /// Load 32 little-endian bytes. Bit 255 (the sign bit) is ignored.
    fn from_bytes(bytes: &[u8; 32]) -> Fe {
        let mut limbs = [0u64; 5];
        let (mut acc, mut bits, mut idx) = (0u128, 0u32, 0usize);
        for limb in &mut limbs {
            while bits < 51 {
                acc |= (bytes[idx] as u128) << bits;
                bits += 8;
                idx += 1;
            }
            *limb = (acc & MASK51 as u128) as u64;
            acc >>= 51;
            bits -= 51;
        }
        Fe(limbs)
    }

    /// Canonical 32-byte little-endian encoding of the value (no sign bit).
    fn to_bytes(&self) -> [u8; 32] {
        let f = self.reduce();
        let mut out = [0u8; 32];
        let (mut acc, mut bits, mut idx) = (0u128, 0u32, 0usize);
        for limb in f.0 {
            acc |= (limb as u128) << bits;
            bits += 51;
            while bits >= 8 {
                out[idx] = acc as u8;
                acc >>= 8;
                bits -= 8;
                idx += 1;
            }
        }
        out[idx] = acc as u8; // the remaining 7 bits
        out
    }

    /// Whether the canonical value is zero.
    fn is_zero(&self) -> bool {
        self.reduce().0 == [0; 5]
    }

    /// Equality of the canonical values. Used on public data only.
    fn eq_canon(a: &Fe, b: &Fe) -> bool {
        a.reduce().0 == b.reduce().0
    }
}

/// `d = -121665/121666`, the curve constant, as 51-bit limbs.
const D: Fe = Fe([
    0x34dca135978a3,
    0x1a8283b156ebd,
    0x5e7a26001c029,
    0x739c663a03cbb,
    0x52036cee2b6ff,
]);
/// `2d`, precomputed for point addition.
const D2: Fe = Fe([
    0x69b9426b2f159,
    0x35050762add7a,
    0x3cf44c0038052,
    0x6738cc7407977,
    0x2406d9dc56dff,
]);
/// `sqrt(-1) = 2^((p-1)/4) mod p`, used to recover x from y.
const SQRT_M1: Fe = Fe([
    0x61b274a0ea0b0,
    0xd5a5fc8f189d,
    0x7ef5e9cbd0c60,
    0x78595a6804c9e,
    0x2b8324804fc1d,
]);

// ---------------------------------------------------------------------------
// Points on Edwards25519 in extended homogeneous coordinates
// ---------------------------------------------------------------------------

/// `-x^2 + y^2 = 1 + d x^2 y^2` as `(X : Y : Z : T)` with `x = X/Z`,
/// `y = Y/Z` and `T = XY/Z`.
#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

/// The base point `B`, the point with `y = 4/5` and even `x`; its encoding is
/// `5866...66`. The tests check this against the encoding.
const BASE: Point = Point {
    x: Fe([
        0x62d608f25d51a,
        0x412a4b4f6592a,
        0x75b7171a4b31d,
        0x1ff60527118fe,
        0x216936d3cd6e5,
    ]),
    y: Fe([
        0x6666666666658,
        0x4cccccccccccc,
        0x1999999999999,
        0x3333333333333,
        0x6666666666666,
    ]),
    z: Fe::ONE,
    t: Fe([
        0x68ab3a5b7dda3,
        0x0eea2a5eadbb,
        0x2af8df483c27e,
        0x332b375274732,
        0x67875f0fd78b7,
    ]),
};

impl Point {
    const IDENTITY: Point = Point {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    /// Unified addition (RFC 8032 section 5.1.4, "add-2008-hwcd-3"). Complete
    /// on this curve: also correct for `P == Q` and for the identity.
    fn add(&self, q: &Point) -> Point {
        let a = Fe::mul(&Fe::sub(&self.y, &self.x), &Fe::sub(&q.y, &q.x));
        let b = Fe::mul(&Fe::add(&self.y, &self.x), &Fe::add(&q.y, &q.x));
        let c = Fe::mul(&Fe::mul(&self.t, &q.t), &D2);
        let zz = Fe::mul(&self.z, &q.z);
        let d = Fe::add(&zz, &zz);
        let e = Fe::sub(&b, &a);
        let f = Fe::sub(&d, &c);
        let g = Fe::add(&d, &c);
        let h = Fe::add(&b, &a);
        Point {
            x: Fe::mul(&e, &f),
            y: Fe::mul(&g, &h),
            z: Fe::mul(&f, &g),
            t: Fe::mul(&e, &h),
        }
    }

    /// Doubling (RFC 8032 section 5.1.4, "dbl-2008-hwcd"): 4 squarings, 3 products.
    fn double(&self) -> Point {
        let a = Fe::square(&self.x);
        let b = Fe::square(&self.y);
        let zz = Fe::square(&self.z);
        let c = Fe::add(&zz, &zz);
        let h = Fe::add(&a, &b);
        let e = Fe::sub(&h, &Fe::square(&Fe::add(&self.x, &self.y)));
        let g = Fe::sub(&a, &b);
        let f = Fe::add(&c, &g);
        Point {
            x: Fe::mul(&e, &f),
            y: Fe::mul(&g, &h),
            z: Fe::mul(&f, &g),
            t: Fe::mul(&e, &h),
        }
    }

    fn negate(&self) -> Point {
        Point {
            x: Fe::neg(&self.x),
            y: self.y,
            z: self.z,
            t: Fe::neg(&self.t),
        }
    }

    /// `self + p` when `choice == 1`, else `self`. The addition is always
    /// performed and the result chosen with a bit mask.
    fn add_selected(&self, p: &Point, choice: u64) -> Point {
        let sum = self.add(p);
        Point {
            x: Fe::select(&sum.x, &self.x, choice),
            y: Fe::select(&sum.y, &self.y, choice),
            z: Fe::select(&sum.z, &self.z, choice),
            t: Fe::select(&sum.t, &self.t, choice),
        }
    }

    /// `[k]B`: 256 doublings and 256 masked additions, whatever the bits of `k`.
    fn mul_base(k: &U256) -> Point {
        let mut acc = Point::IDENTITY;
        for i in (0..256).rev() {
            acc = acc.double();
            acc = acc.add_selected(&BASE, k.bit(i));
        }
        acc
    }

    /// `[s]B + [k]P` in one pass: 256 doublings and 512 masked additions.
    fn mul_base_plus(s: &U256, k: &U256, p: &Point) -> Point {
        let mut acc = Point::IDENTITY;
        for i in (0..256).rev() {
            acc = acc.double();
            acc = acc.add_selected(&BASE, s.bit(i));
            acc = acc.add_selected(p, k.bit(i));
        }
        acc
    }

    /// Canonical encoding: `y` little-endian, with the low bit of `x` as bit 255.
    fn to_bytes(&self) -> [u8; 32] {
        let zinv = self.z.invert();
        let x = Fe::mul(&self.x, &zinv);
        let y = Fe::mul(&self.y, &zinv);
        let mut out = y.to_bytes();
        out[31] |= (x.to_bytes()[0] & 1) << 7;
        out
    }

    /// Decode a canonical encoding. Returns `None` when `y >= p`, when no `x`
    /// solves the curve equation, or when `x = 0` and the sign bit is set.
    /// Branches on its input, which is public data.
    fn decode(bytes: &[u8; 32]) -> Option<Point> {
        let sign = u64::from(bytes[31] >> 7);
        let mut yb = *bytes;
        yb[31] &= 0x7f;
        if !U256::from_le_bytes(&yb).lt(P) {
            return None;
        }
        let y = Fe::from_bytes(&yb);
        let y2 = Fe::square(&y);
        let u = Fe::sub(&y2, &Fe::ONE); // u = y^2 - 1
        let v = Fe::add(&Fe::mul(&D, &y2), &Fe::ONE); // v = d y^2 + 1
        let v3 = Fe::mul(&Fe::square(&v), &v);
        let v7 = Fe::mul(&Fe::square(&v3), &v);
        // x = u v^3 (u v^7)^((p-5)/8); then v x^2 = u when u/v is a square,
        // and x * sqrt(-1) is the root otherwise.
        let x = Fe::mul(&Fe::mul(&u, &v3), &Fe::mul(&u, &v7).pow_p58());
        let mut x = x;
        if !Fe::eq_canon(&Fe::mul(&v, &Fe::square(&x)), &u) {
            x = Fe::mul(&x, &SQRT_M1);
            if !Fe::eq_canon(&Fe::mul(&v, &Fe::square(&x)), &u) {
                return None;
            }
        }
        if x.is_zero() && sign == 1 {
            return None;
        }
        // The sign bit selects which of the two roots (x or -x) is meant.
        if x.to_bytes()[0] & 1 != sign as u8 {
            x = Fe::neg(&x);
        }
        Some(Point {
            x,
            y,
            z: Fe::ONE,
            t: Fe::mul(&x, &y),
        })
    }
}

// ---------------------------------------------------------------------------
// Scalars mod L = 2^252 + 27742317777372353535851937790883648493
// ---------------------------------------------------------------------------

/// A 256-bit integer as four little-endian 64-bit limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct U256([u64; 4]);

impl U256 {
    fn from_le_bytes(b: &[u8; 32]) -> U256 {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            *limb = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        }
        U256(l)
    }

    fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
        }
        out
    }

    /// Bit `i` of the scalar, as 0 or 1. The index is always a loop counter.
    fn bit(self, i: usize) -> u64 {
        (self.0[i >> 6] >> (i & 63)) & 1
    }

    fn wrapping_add(self, rhs: U256) -> U256 {
        let mut r = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            let (s, c1) = self.0[i].overflowing_add(rhs.0[i]);
            let (s, c2) = s.overflowing_add(carry);
            r[i] = s;
            carry = c1 as u64 + c2 as u64;
        }
        U256(r)
    }

    fn wrapping_sub(self, rhs: U256) -> U256 {
        let mut r = [0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d, b2) = d.overflowing_sub(borrow);
            r[i] = d;
            borrow = b1 as u64 + b2 as u64;
        }
        U256(r)
    }

    /// `self < rhs`, without branching on the values.
    fn lt(self, rhs: U256) -> bool {
        let mut borrow = 0u64;
        for i in 0..4 {
            let (d, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (_, b2) = d.overflowing_sub(borrow);
            borrow = b1 as u64 | b2 as u64;
        }
        borrow != 0
    }

    /// `a` if `choice == 1`, else `b`. Bit-masked.
    fn select(a: &U256, b: &U256, choice: u64) -> U256 {
        let mask = 0u64.wrapping_sub(choice);
        let mut r = [0u64; 4];
        for i in 0..4 {
            r[i] = b.0[i] ^ ((a.0[i] ^ b.0[i]) & mask);
        }
        U256(r)
    }
}

/// The group order L as four little-endian limbs.
const L: U256 = U256([0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0, 1 << 60]);
/// `C = L - 2^252`, so that `2^252 = -C (mod L)`. Two limbs; `C < 2^125`.
const C: [u64; 2] = [0x5812_631a_5cf5_d3ed, 0x0001_4def_9de_a2f7_9cd6];
/// `p = 2^255 - 19` as four little-endian limbs.
const P: U256 = U256([
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
]);

/// Schoolbook product of two little-endian limb arrays. The caller must keep
/// `a.len() + b.len() <= 8` and the product below `2^512`.
fn mul_limbs(a: &[u64], b: &[u64]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for (i, &ai) in a.iter().enumerate() {
        let mut carry: u128 = 0;
        for (j, &bj) in b.iter().enumerate() {
            let v = ai as u128 * bj as u128 + out[i + j] as u128 + carry;
            out[i + j] = v as u64;
            carry = v >> 64;
        }
        out[i + b.len()] += carry as u64;
    }
    out
}

/// Split a 512-bit value into its low 252 bits and the rest (shifted down).
fn split252(x: &[u64; 8]) -> (U256, [u64; 8]) {
    const LOW60: u64 = (1 << 60) - 1;
    let lo = U256([x[0], x[1], x[2], x[3] & LOW60]);
    let hi = [
        (x[3] >> 60) | (x[4] << 4),
        (x[4] >> 60) | (x[5] << 4),
        (x[5] >> 60) | (x[6] << 4),
        (x[6] >> 60) | (x[7] << 4),
        x[7] >> 60,
        0,
        0,
        0,
    ];
    (lo, hi)
}

/// Reduce a 512-bit little-endian integer modulo L, branch-free.
///
/// With `2^252 = -C (mod L)` and `x = lo1 + 2^252 hi1`, `x = lo1 - C*hi1`.
/// `C*hi1 < 2^385`, so splitting it again gives `hi2 < 2^133`, and a third
/// split gives `hi3 < 2^6`. Then `x = lo1 - lo2 + lo3 - C*hi3 (mod L)`, where
/// every term is below `2^252` except the last, which is below `2^131`.
fn sc_reduce(x: &[u64; 8]) -> U256 {
    let (lo1, hi1) = split252(x);
    let t1 = mul_limbs(&hi1[..6], &C);
    let (lo2, hi2) = split252(&t1);
    let t2 = mul_limbs(&hi2[..6], &C);
    let (lo3, hi3) = split252(&t2);
    let t3 = mul_limbs(&hi3[..6], &C);
    // Two copies of L keep the intermediate result non-negative; the sum is
    // then below 4L.
    let mut s = lo1
        .wrapping_add(lo3)
        .wrapping_add(L)
        .wrapping_add(L)
        .wrapping_sub(lo2)
        .wrapping_sub(U256([t3[0], t3[1], t3[2], t3[3]]));
    // Below 4L, so three subtractions suffice; run four for margin.
    for _ in 0..4 {
        s = U256::select(&s.wrapping_sub(L), &s, (!s.lt(L)) as u64);
    }
    s
}

/// `s mod L` for a scalar known to be below 2L: one masked subtraction.
fn reduce_once(s: U256) -> U256 {
    U256::select(&s.wrapping_sub(L), &s, (!s.lt(L)) as u64)
}

fn digest_to_limbs(d: &[u8; 64]) -> [u64; 8] {
    let mut l = [0u64; 8];
    for (i, limb) in l.iter_mut().enumerate() {
        *limb = u64::from_le_bytes(d[i * 8..i * 8 + 8].try_into().unwrap());
    }
    l
}

/// The clamped secret scalar `a` and the 32-byte nonce prefix from a seed.
fn expand(sk: &SecretKey) -> (U256, [u8; 32]) {
    let h = sha512(&sk.0);
    let mut sb = [0u8; 32];
    sb.copy_from_slice(&h[..32]);
    // Clear the low three bits and bit 255, set bit 254 (a multiple of 8).
    sb[0] &= 0xf8;
    sb[31] = (sb[31] & 0x7f) | 0x40;
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&h[32..]);
    (U256::from_le_bytes(&sb), prefix)
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Ed25519 secret key: the 32-byte seed from which the signing scalar and the
/// nonce prefix are derived.
///
/// There is deliberately no key generator here: take the seed from a hardware
/// RNG or another cryptographically secure source ([`crate::rng`] is not one).
/// The `Debug` output is redacted so keys are not leaked by logging.
#[derive(Clone, Copy)]
pub struct SecretKey(pub [u8; 32]);

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(<32 redacted bytes>)")
    }
}

impl SecretKey {
    /// The matching verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(self)
    }

    /// Deterministic signature over `msg` (64 bytes, `R || S`).
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        sign(self, msg)
    }
}

/// Ed25519 verifying (public) key: the canonical 32-byte encoding of `[s]B`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyingKey(pub [u8; 32]);

impl From<&SecretKey> for VerifyingKey {
    fn from(sk: &SecretKey) -> Self {
        let (a, _) = expand(sk);
        VerifyingKey(Point::mul_base(&a).to_bytes())
    }
}

impl VerifyingKey {
    /// Check a signature, rejecting non-canonical encodings and `S >= L`.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<(), SignError> {
        verify(self, msg, sig)
    }
}

/// Why a signature was rejected. Nothing here reveals secrets: every input
/// to [`verify`] is public.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    /// The verifying key is not a canonical encoding of a curve point:
    /// `y >= p`, no `x` solves the curve equation, or `x = 0` with the sign
    /// bit set.
    InvalidKey,
    /// `R` (bytes 0..32 of the signature) is not a canonical encoding of a
    /// curve point, for the same reasons.
    InvalidR,
    /// `S` (bytes 32..64 of the signature) is not below the group order L.
    ScalarNotReduced,
    /// The verification equation `[S]B = R + [k]A` does not hold.
    Mismatch,
}

impl core::fmt::Display for SignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            SignError::InvalidKey => "verifying key is not a canonical curve point",
            SignError::InvalidR => "signature R is not a canonical curve point",
            SignError::ScalarNotReduced => "signature S is not below the group order",
            SignError::Mismatch => "signature does not verify",
        };
        f.write_str(s)
    }
}

/// Deterministic Ed25519 signature (RFC 8032 section 5.1.6).
///
/// The nonce is `r = SHA-512(prefix || msg)`, so the signature is a function
/// of `(seed, message)` alone: signing needs no randomness, and a node can
/// neither run out of entropy nor accidentally reuse a nonce.
pub fn sign(sk: &SecretKey, msg: &[u8]) -> [u8; 64] {
    let (a, prefix) = expand(sk);
    let a_bytes = Point::mul_base(&a).to_bytes();

    let mut h = Sha512::new();
    h.update(&prefix);
    h.update(msg);
    let r = sc_reduce(&digest_to_limbs(&h.finalize()));
    let r_bytes = Point::mul_base(&r).to_bytes();

    let mut h = Sha512::new();
    h.update(&r_bytes);
    h.update(&a_bytes);
    h.update(msg);
    let k = sc_reduce(&digest_to_limbs(&h.finalize()));

    // S = r + k*a (mod L); both r and the product are reduced, so one
    // conditional subtraction is enough.
    let s = reduce_once(sc_reduce(&mul_limbs(&k.0, &a.0)).wrapping_add(r));

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(&s.to_le_bytes());
    sig
}

/// Verify `sig = R || S` over `msg`.
///
/// Decodes the key and `R` strictly, requires `S < L`, then checks
/// `[S]B = R + [k]A` with `k = SHA-512(R || A || msg) mod L`, in the
/// equivalent form `[S]B + [k](-A) = R` so one joint double-and-add suffices.
pub fn verify(vk: &VerifyingKey, msg: &[u8], sig: &[u8; 64]) -> Result<(), SignError> {
    let a = Point::decode(&vk.0).ok_or(SignError::InvalidKey)?;
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[..32]);
    Point::decode(&r_bytes).ok_or(SignError::InvalidR)?;
    let s = U256::from_le_bytes(sig[32..].try_into().unwrap());
    if !s.lt(L) {
        return Err(SignError::ScalarNotReduced);
    }

    let mut h = Sha512::new();
    h.update(&r_bytes);
    h.update(&vk.0);
    h.update(msg);
    let k = sc_reduce(&digest_to_limbs(&h.finalize()));

    if Point::mul_base_plus(&s, &k, &a.negate()).to_bytes() == r_bytes {
        Ok(())
    } else {
        Err(SignError::Mismatch)
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> std::vec::Vec<u8> {
        let b = s.as_bytes();
        (0..b.len() / 2)
            .map(|i| {
                u8::from_str_radix(core::str::from_utf8(&b[2 * i..2 * i + 2]).unwrap(), 16).unwrap()
            })
            .collect()
    }

    fn hex(d: &[u8]) -> std::string::String {
        d.iter().map(|b| std::format!("{b:02x}")).collect()
    }

    /// Deterministic test bytes, derived exactly like the Python generator:
    /// SHA-256(label || u32-le counter) blocks, truncated to `n` bytes.
    fn xof(label: &[u8], n: usize) -> std::vec::Vec<u8> {
        let mut out = std::vec::Vec::new();
        for i in 0u32.. {
            out.extend_from_slice(&crate::hash::sha256(&[label, &i.to_le_bytes()].concat()));
            if out.len() >= n {
                break;
            }
        }
        out.truncate(n);
        out
    }

    /// How a vector's message is given: as hex, or as `xof(label, len)`.
    enum Msg {
        Hex(&'static str),
        Xof(&'static [u8], usize),
    }

    struct Vector {
        seed: &'static str,
        pk: &'static str,
        msg: Msg,
        sig: &'static str,
    }

    const fn v(seed: &'static str, pk: &'static str, msg: Msg, sig: &'static str) -> Vector {
        Vector { seed, pk, msg, sig }
    }

    /// Reference vectors computed by an independent pure-Python Ed25519
    /// (affine coordinates, `pow(x, p-2, p)` inverses); see docs/SIGNING.md.
    /// The first three are RFC 8032 section 7.1, TEST 1-3. The rest have
    /// message lengths 1, 32, 121, 1023, 0 and 517 bytes.
    const VECTORS: [Vector; 9] = [
        v(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            Msg::Hex(""),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        v(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            Msg::Hex("72"),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        v(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            Msg::Hex("af82"),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
        v(
            "3f5592a4ad2815472046a234f7d1d98507b62f001a382bc8a2463177c95d6f0d",
            "194f475b1b074f6f91cdac522d9d90972f43d9cf042bd1eb9edc6748be56f411",
            Msg::Xof(b"csfl-ed25519-msg-1", 1),
            "f91b27715cef4793ffd8a38d27aef683f5ae99aea077df4a9badd9d3b4b5c1976a9c7e09b706f1e9eb8a337e0ae3670945fcc397e7d8923e6811908a1557da00",
        ),
        v(
            "734776d3e06c65008c401f11e63de590beab3033c56d84b3feeb748cda7d36bb",
            "91daf97f398b0c5530ccc25c92385ba37617d75e46c722a374da642a7baa833b",
            Msg::Xof(b"csfl-ed25519-msg-2", 32),
            "592b81e1bdc826298883c7a05c2192306f7d07db62b8cdf37ab41d53b007c9156bd9e8f710d7a3b7394fbf698aec81278db4cf4ec9bf26ed6c77e484a8f48407",
        ),
        v(
            "b9146ca1af34807247a2d7c7f36be3023fcef4c30bc8f63bf270bbe948bacddf",
            "2557d0a98aca2779c18d3d6f9cf2ad7450aab9bda682dcc1a7fc81bba5ccb791",
            Msg::Xof(b"csfl-ed25519-msg-3", 121),
            "f0cce43b7411d60c1ec5910c2678349f1815938a309970893c428872ffdefdc464195483bf1ddd73d5692dbe73ee105d5c4f8f5c5b49f52633851cbc1b57db0c",
        ),
        v(
            "eadd5b1d9ffb944893db1a5e3dfd29805c01646418d2151f43439ee7d2af689b",
            "5166a81d27f0bc2a32d215a3035bffc0ab9ef77020c313641f930648d15fd9f0",
            Msg::Xof(b"csfl-ed25519-msg-4", 1023),
            "5b8b3af843a47b8d615c90d0720002efb16a66db71ed65fb76b7cd1d9bc85d253877a43bc8e152e605731812bcc2a8f66e6f1728df984aef0c27867da99e9304",
        ),
        v(
            "46cecdfce8147e623ba7e6d2b36268e275f1e5592f469f7c3117f96815fccf68",
            "0ff390ea05797b452dd801be5fd2c0cc7284c431241f7e4a0bf590fe04958638",
            Msg::Xof(b"csfl-ed25519-msg-5", 0),
            "d37c6ca6eedfebdf8f36da2164fe009b3cf55bfea46d94c05eca0debfa2b496d4bfe37aa9e645f544a5f3283ac15bbd44e90c45372dfb6ad65696b09fdcae705",
        ),
        v(
            "42e9f2c3671dab76fc618d5f426c83b51079c234101d616826ae082954d7ac25",
            "6c0f91822e5a3e14c89863ba02fb1e7ab83b0bd9581df0ace2f8cc3a94e56f7f",
            Msg::Xof(b"csfl-ed25519-msg-6", 517),
            "ada3302daacfa0ee4528732c9fee49940aac9cc2652073ff05e3c6fefdffc4d85f8305baba0d1b8792d491c8aa03ed73a83283dcf51cb7603cbbe2e027d7f30f",
        ),
    ];

    fn message(m: &Msg) -> std::vec::Vec<u8> {
        match m {
            Msg::Hex(h) => unhex(h),
            Msg::Xof(label, n) => xof(label, *n),
        }
    }

    fn bytes32(s: &str) -> [u8; 32] {
        let mut b = [0u8; 32];
        b.copy_from_slice(&unhex(s));
        b
    }

    fn bytes64(s: &str) -> [u8; 64] {
        let mut b = [0u8; 64];
        b.copy_from_slice(&unhex(s));
        b
    }

    fn key(s: &str) -> VerifyingKey {
        VerifyingKey(bytes32(s))
    }

    fn scalar(s: &str) -> U256 {
        U256::from_le_bytes(&bytes32(s))
    }

    #[test]
    fn reference_vectors_sign_and_verify() {
        for (i, vec) in VECTORS.iter().enumerate() {
            let sk = SecretKey(bytes32(vec.seed));
            let vk = VerifyingKey::from(&sk);
            assert_eq!(hex(&vk.0), vec.pk, "public key of vector {i}");
            assert_eq!(vk, sk.verifying_key(), "vector {i}");
            let msg = message(&vec.msg);
            let s = sign(&sk, &msg);
            assert_eq!(
                hex(&s),
                vec.sig,
                "signature of vector {i} ({} bytes)",
                msg.len()
            );
            assert_eq!(s, sk.sign(&msg), "vector {i}");
            assert_eq!(verify(&vk, &msg, &s), Ok(()), "vector {i}");
            assert_eq!(vk.verify(&msg, &s), Ok(()), "vector {i}");
            assert_eq!(verify(&vk, &msg, &bytes64(vec.sig)), Ok(()), "vector {i}");
            // The same signature over any different message from the table fails.
            for other in VECTORS.iter() {
                let m2 = message(&other.msg);
                if m2 != msg {
                    assert_eq!(
                        verify(&vk, &m2, &s),
                        Err(SignError::Mismatch),
                        "vector {i}, other message"
                    );
                }
            }
        }
        // Message lengths cover 0, 1, 2, 32, 121, 517 and 1023 bytes.
        let lens: std::vec::Vec<usize> = VECTORS.iter().map(|v| message(&v.msg).len()).collect();
        for n in [0usize, 1, 2, 32, 121, 517, 1023] {
            assert!(lens.contains(&n), "no vector with a {n}-byte message");
        }
        // The secret key's Debug output does not reveal it.
        let dbg = std::format!("{:?}", SecretKey(bytes32(VECTORS[0].seed)));
        assert_eq!(dbg, "SecretKey(<32 redacted bytes>)");
    }

    /// Vector 3 (a 1-byte message), reused by the negative tests.
    struct Fixture {
        sk: SecretKey,
        vk: VerifyingKey,
        msg: std::vec::Vec<u8>,
        sig: [u8; 64],
    }

    fn fixture() -> Fixture {
        let sk = SecretKey(bytes32(VECTORS[3].seed));
        let vk = VerifyingKey::from(&sk);
        let msg = message(&VECTORS[3].msg);
        let sig = sign(&sk, &msg);
        assert_eq!(hex(&sig), VECTORS[3].sig);
        Fixture { sk, vk, msg, sig }
    }

    #[test]
    fn rejects_tampered_message_signature_and_wrong_key() {
        let f = fixture();
        // Every single-bit flip of the message is rejected.
        for bit in 0..8 {
            let mut m = f.msg.clone();
            m[0] ^= 1 << bit;
            assert_eq!(
                verify(&f.vk, &m, &f.sig),
                Err(SignError::Mismatch),
                "message bit {bit}"
            );
        }
        // So is any change of length.
        let mut longer = f.msg.clone();
        longer.push(0);
        assert_eq!(verify(&f.vk, &longer, &f.sig), Err(SignError::Mismatch));
        assert_eq!(verify(&f.vk, &[], &f.sig), Err(SignError::Mismatch));
        // Every single-bit flip anywhere in the 64-byte signature is rejected.
        for bit in 0..64 * 8 {
            let mut s = f.sig;
            s[bit / 8] ^= 1 << (bit % 8);
            assert!(
                verify(&f.vk, &f.msg, &s).is_err(),
                "signature bit {bit} accepted"
            );
        }
        // Under another vector's key the signature does not verify.
        assert_eq!(
            verify(&key(VECTORS[4].pk), &f.msg, &f.sig),
            Err(SignError::Mismatch)
        );
    }

    #[test]
    fn rejects_s_not_below_l() {
        let f = fixture();
        let s_val = U256::from_le_bytes(f.sig[32..].try_into().unwrap());
        assert!(s_val.lt(L));
        // S + L satisfies [S+L]B = [S]B, so a verifier that only checked the
        // group equation would accept this second encoding of the signature.
        let mut malleable = f.sig;
        malleable[32..].copy_from_slice(&s_val.wrapping_add(L).to_le_bytes());
        assert_eq!(
            hex(&malleable),
            "f91b27715cef4793ffd8a38d27aef683f5ae99aea077df4a9badd9d3b4b5c197\
             57707466d1690342c2272b21e9dc461e45fcc397e7d8923e6811908a1557da10"
        );
        assert_eq!(
            verify(&f.vk, &f.msg, &malleable),
            Err(SignError::ScalarNotReduced)
        );
        for (s_hex, want) in [
            // L itself.
            (
                "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
                Err(SignError::ScalarNotReduced),
            ),
            // L - 1 is in range; the equation then fails.
            (
                "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
                Err(SignError::Mismatch),
            ),
            // 2^256 - 1.
            (
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                Err(SignError::ScalarNotReduced),
            ),
            // 0 is in range too.
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                Err(SignError::Mismatch),
            ),
        ] {
            let mut s = f.sig;
            s[32..].copy_from_slice(&bytes32(s_hex));
            assert_eq!(verify(&f.vk, &f.msg, &s), want, "S = {s_hex}");
        }
        assert_eq!(
            L.to_le_bytes(),
            bytes32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
        );
    }

    #[test]
    fn rejects_non_canonical_r_and_key() {
        let f = fixture();
        // A signature with R = identity is valid (it is what r = 0 mod L
        // gives). Build it directly: S = SHA-512(R || A || M) * a mod L.
        let (a, _) = expand(&f.sk);
        let mut r_id = [0u8; 32];
        r_id[0] = 1; // y = 1, x = 0, sign bit 0: the identity
        let mut h = Sha512::new();
        h.update(&r_id);
        h.update(&f.vk.0);
        h.update(&f.msg);
        let k = sc_reduce(&digest_to_limbs(&h.finalize()));
        let s0 = sc_reduce(&mul_limbs(&k.0, &a.0));
        // Cross-check the scalar arithmetic against the Python value.
        assert_eq!(
            hex(&s0.to_le_bytes()),
            "ed12691bb6800b6b39171ea52e4fe0663c959887b1ee72569489a8a6cc9cdc05"
        );
        let mut sig_id = [0u8; 64];
        sig_id[..32].copy_from_slice(&r_id);
        sig_id[32..].copy_from_slice(&s0.to_le_bytes());
        assert_eq!(
            verify(&f.vk, &f.msg, &sig_id),
            Ok(()),
            "R = identity, canonical"
        );

        // y = 1 + p encodes the same identity once reduced mod p, so a
        // verifier that reduced y would accept this. It is rejected instead.
        let r_one_plus_p = U256([1, 0, 0, 0]).wrapping_add(P).to_le_bytes();
        assert_eq!(r_one_plus_p[0], 0xee);
        assert!(r_one_plus_p[1..31].iter().all(|&b| b == 0xff));
        assert_eq!(r_one_plus_p[31], 0x7f);
        let mut sig_nc = sig_id;
        sig_nc[..32].copy_from_slice(&r_one_plus_p);
        assert_eq!(
            verify(&f.vk, &f.msg, &sig_nc),
            Err(SignError::InvalidR),
            "R = 1 + p"
        );

        // Other R encodings: y = p (non-canonical), the identity with the sign
        // bit set (non-canonical x = 0), y = 2 (not on the curve), and two
        // genuine curve points, y = 0 (x = +-sqrt(-1)) and y = 3, that simply
        // do not satisfy the equation with this S.
        let mut id_sign = r_id;
        id_sign[31] |= 0x80;
        let y0 = [0u8; 32];
        let mut y2 = [0u8; 32];
        y2[0] = 2;
        let mut y3 = [0u8; 32];
        y3[0] = 3;
        for (r, want) in [
            (P.to_le_bytes(), Err(SignError::InvalidR)),
            (id_sign, Err(SignError::InvalidR)),
            (y2, Err(SignError::InvalidR)),
            (y0, Err(SignError::Mismatch)),
            (y3, Err(SignError::Mismatch)),
        ] {
            let mut s = f.sig;
            s[..32].copy_from_slice(&r);
            assert_eq!(verify(&f.vk, &f.msg, &s), want, "R = {}", hex(&r));
        }
        assert!(
            Point::decode(&id_sign).is_none(),
            "identity with the sign bit set decodes"
        );
        assert!(Point::decode(&y2).is_none(), "y = 2 is not on the curve");
        assert!(Point::decode(&y0).is_some() && Point::decode(&y3).is_some());

        // Non-canonical verifying keys, then two well-formed keys that simply
        // are not the signing key.
        let mut id_key = [0u8; 32];
        id_key[0] = 1;
        let mut id_key_sign = id_key;
        id_key_sign[31] |= 0x80;
        let mut y3_key = [0u8; 32];
        y3_key[0] = 3;
        for (k, want) in [
            (P.to_le_bytes(), Err(SignError::InvalidKey)), // y = p
            (r_one_plus_p, Err(SignError::InvalidKey)),    // y = 1 + p
            (id_key_sign, Err(SignError::InvalidKey)),     // identity with the sign bit set
            (y2, Err(SignError::InvalidKey)),              // y = 2: not on the curve
            (id_key, Err(SignError::Mismatch)), // the identity: a genuine key, but not ours
            (y3_key, Err(SignError::Mismatch)), // y = 3: on the curve, but not our key
        ] {
            assert_eq!(
                verify(&VerifyingKey(k), &f.msg, &f.sig),
                want,
                "key = {}",
                hex(&k)
            );
        }
        // The verifying key derived from the seed decodes, and re-encodes identically.
        let a_point = Point::decode(&f.vk.0).unwrap();
        assert_eq!(a_point.to_bytes(), f.vk.0);
    }

    #[test]
    fn scalar_reduction_matches_python() {
        // (x, x mod L) for 512-bit x, computed with Python integers. The last
        // two are 2^512 - 1 and 7 L + 12345.
        const CASES: [(&str, &str); 8] = [
            ("542af0d40945871d1b6f213f89f4990971f8c590736c46dfb6de267adfe39fe5138ad8da6a1ea086c02423e3fc22326c97bddf726cce86b5a5ef76a981ea68e2",
             "25dc896424580bdec079aa2addde18101697c043e93fc773b112a51a43ee6003"),
            ("92af6d20ac8ffa4c174ebeaa07357a718f75ef80b757792bc21ff9b57b4736f8013dfa02022a1417088dbd076a7cb6149c442bba753bd9c93041dfbc3a159f94",
             "20882e61bf4bb5a6ec28bcb5abd48f2df37609a131eeb30c66d7baf6b55be304"),
            ("0782b47503f4cd51fccbeddf965bb9a9a2e7aa3bbd6d225e72d67ceddd2b3944fb70a13f0f7877a08aed861c3ae3db7f77cfb3eedc812b0e9fb9f938a8c22226",
             "1d13413353646e3f27fe99454e377ce9a66d8e48cae7a86d8c059f88cb1f6e0f"),
            ("2431d01a8723b94003dc9374e77f37164824f59f2f21e3bfee4bbaef6b4704dc93824bfb9edfb9ac735cfe36ce0a854e9e4e6c77bf68b1a9cd13d49061ac99a0",
             "1facb49380d89e646db2bb5f2f0c6c4c9c158a016b46fb9603c2c55b8cc02a0d"),
            ("705118731c2d2d46d7cb3b6eb4d5db8cfd2f6f9ce826dd3f7644f0daed739fd88596c4c929c8687c052ebf0f88453d19faf596c39ba7754f9c31f8c0d0166511",
             "b82352b0d436f2df4f2e527907c62f1b8a82028012726e47e803a88cb545a709"),
            ("ab7f721f3aa3a67189cba881f29ed36be6412aafd812e02688a20b380f6b8e1228411c95ed3884ba7863410e3c3a8b8850f9b387ebb7169dc56f4071b7a24f27",
             "c598a9b278e9fe76a8bf7257a6dc1f90fbf7233418c287f41ca41b0de18b0305"),
            ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
             "000f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903"),
            ("b4fbb88ab8b58068dc49c57416d51892000000000000000000000000000000700000000000000000000000000000000000000000000000000000000000000000",
             "3930000000000000000000000000000000000000000000000000000000000000"),
        ];
        for (x_hex, want_hex) in CASES {
            assert_eq!(
                hex(&sc_reduce(&digest_to_limbs(&bytes64(x_hex))).to_le_bytes()),
                want_hex,
                "x = {x_hex}"
            );
        }
        // (k, a, k*a mod L): the product path signing uses.
        const PRODUCTS: [(&str, &str, &str); 4] = [
            (
                "65f74ffd1a611e185a096e6baf24e1f60147d1c537a340049a9abc9a2fe87c0b",
                "10e7268e6fe11c243dbe6b4bd3830ed6390d94f9ab7926a7a885598a21428d78",
                "fce2939d634090f97095d7961e67cae85523126e2876756ddcd5e228e3ce9f07",
            ),
            (
                "3fe0489967bc35168e9af4bef97897119ed677ffa47a19931d2ef87ed1f7250f",
                "983010e7a9376d333408059857e8875eb3193a41cd9f724bad784abb6ded4773",
                "dcf41df3224fb8a97e2c1b9d5581a1e75aa5956ff3e527294b43b99b78d7d703",
            ),
            (
                "5a46142ca0e96476629f14b39d26fb95f55a34149cb7b828abd005a09bedb806",
                "105bffd283f8ec5d47ea0d5c6b65401f9623e0615e02789b9daf1f3a03d9e950",
                "3e4486df5fec94998e456e6963979c505deff3ba8900e7c09412590e4b02a60d",
            ),
            (
                "9a0907adb05a2d34a9204065880807e59342adb3f3f4c70bafd0fe27a28fd804",
                "98995e186f074357a40bee58c25d40135e3ed9ea11db0809f00f5bcc0430af64",
                "59da949e9d615c1152e4f7369f8780fcc1f58a7bc00dfcee4be8f041ff6d200d",
            ),
        ];
        for (k_hex, a_hex, want_hex) in PRODUCTS {
            let got = sc_reduce(&mul_limbs(&scalar(k_hex).0, &scalar(a_hex).0));
            assert_eq!(hex(&got.to_le_bytes()), want_hex, "k = {k_hex}");
        }
        // The masked comparison and selection used for the S < L check.
        assert!(L.wrapping_sub(U256([1, 0, 0, 0])).lt(L));
        assert!(!L.lt(L));
        assert!(!L.wrapping_add(U256([1, 0, 0, 0])).lt(L));
        let big = U256([u64::MAX; 4]);
        assert!(!big.lt(L) && L.lt(big));
        assert_eq!(
            U256::select(&U256([7, 0, 0, 0]), &U256([9, 0, 0, 0]), 1).0[0],
            7
        );
        assert_eq!(
            U256::select(&U256([7, 0, 0, 0]), &U256([9, 0, 0, 0]), 0).0[0],
            9
        );
    }

    #[test]
    fn field_and_group_consistency() {
        // The base point encodes as 5866...66 and its T is X*Y.
        assert_eq!(
            hex(&BASE.to_bytes()),
            "5866666666666666666666666666666666666666666666666666666666666666"
        );
        assert!(Fe::eq_canon(&Fe::mul(&BASE.x, &BASE.y), &BASE.t));
        assert_eq!(
            Point::decode(&BASE.to_bytes()).unwrap().to_bytes(),
            BASE.to_bytes()
        );
        // Identity laws, and the order of B is L.
        assert_eq!(BASE.add(&Point::IDENTITY).to_bytes(), BASE.to_bytes());
        assert_eq!(Point::IDENTITY.add(&BASE).to_bytes(), BASE.to_bytes());
        assert_eq!(
            Point::IDENTITY.double().to_bytes(),
            Point::IDENTITY.to_bytes()
        );
        assert_eq!(Point::mul_base(&L).to_bytes(), Point::IDENTITY.to_bytes());
        assert_eq!(
            Point::mul_base(&U256([1, 0, 0, 0])).to_bytes(),
            BASE.to_bytes()
        );
        assert_eq!(
            Point::mul_base(&U256([0; 4])).to_bytes(),
            Point::IDENTITY.to_bytes()
        );

        // Field identities on a deterministic walk through the field.
        let mut x = Fe([1, 2, 3, 4, 5]);
        for _ in 0..24 {
            let b = Fe::add(&x, &Fe([7, 0, 0, 0, 0]));
            let c = Fe::sub(&x, &Fe([0, 1, 0, 0, 0]));
            assert!(Fe::eq_canon(
                &Fe::mul(&Fe::mul(&x, &b), &c),
                &Fe::mul(&x, &Fe::mul(&b, &c))
            ));
            assert!(Fe::eq_canon(
                &Fe::add(&Fe::add(&x, &b), &c),
                &Fe::add(&x, &Fe::add(&b, &c))
            ));
            assert!(Fe::eq_canon(&Fe::add(&Fe::sub(&x, &b), &b), &x));
            assert!(Fe::eq_canon(&Fe::mul(&x, &x.invert()), &Fe::ONE));
            assert!(Fe::eq_canon(&Fe::square(&x), &Fe::mul(&x, &x)));
            assert!(Fe::eq_canon(&Fe::sub(&x, &x), &Fe::ZERO));
            assert!(Fe::eq_canon(&Fe::add(&Fe::neg(&x), &x), &Fe::ZERO));
            assert!(Fe::eq_canon(&Fe::add(&x, &Fe::ZERO), &x));
            assert!(Fe::eq_canon(&Fe::mul(&x, &Fe::ONE), &x));
            // Canonical encodings round-trip, and select picks by mask.
            assert_eq!(Fe::from_bytes(&x.to_bytes()).to_bytes(), x.to_bytes());
            assert!(Fe::eq_canon(&Fe::select(&x, &Fe::ONE, 1), &x));
            assert!(Fe::eq_canon(&Fe::select(&x, &Fe::ONE, 0), &Fe::ONE));
            // Lazy representatives: x + p and x - p encode like x.
            let p_fe = Fe::from_bytes(&P.to_le_bytes());
            assert!(Fe::eq_canon(&Fe::add(&x, &p_fe), &x));
            assert!(Fe::eq_canon(&Fe::sub(&x, &p_fe), &x));
            x = Fe::add(&Fe::mul(&x, &Fe([3, 0, 0, 0, 0])), &Fe::ONE);
        }
        // p itself is 0, and p + 1 is 1.
        assert!(Fe::from_bytes(&P.to_le_bytes()).is_zero());
        assert!(Fe::eq_canon(
            &Fe::add(&Fe::from_bytes(&P.to_le_bytes()), &Fe::ONE),
            &Fe::ONE
        ));
        assert!(Fe::ZERO.invert().is_zero());

        // Group laws on real points.
        let p1 = Point::mul_base(&scalar(
            "65f74ffd1a611e185a096e6baf24e1f60147d1c537a340049a9abc9a2fe87c0b",
        ));
        let p2 = Point::mul_base(&scalar(
            "3fe0489967bc35168e9af4bef97897119ed677ffa47a19931d2ef87ed1f7250f",
        ));
        let p3 = Point::mul_base(&U256([7, 0, 0, 0]));
        assert_eq!(p1.add(&p1).to_bytes(), p1.double().to_bytes());
        assert_eq!(p1.add(&p2).to_bytes(), p2.add(&p1).to_bytes());
        assert_eq!(
            p1.add(&p2).add(&p3).to_bytes(),
            p1.add(&p2.add(&p3)).to_bytes()
        );
        // [100]B by repeated addition equals the double-and-add result.
        let mut acc = Point::IDENTITY;
        for _ in 0..100 {
            acc = acc.add(&BASE);
        }
        assert_eq!(
            acc.to_bytes(),
            Point::mul_base(&U256([100, 0, 0, 0])).to_bytes()
        );
        // Encode/decode, negation, and inverses.
        let enc = p1.to_bytes();
        assert_eq!(Point::decode(&enc).unwrap().to_bytes(), enc);
        assert_eq!(p1.negate().negate().to_bytes(), enc);
        assert_eq!(p1.add(&p1.negate()).to_bytes(), Point::IDENTITY.to_bytes());
        assert_eq!(
            p1.add(&p1.double()).to_bytes(),
            p1.double().add(&p1).to_bytes()
        );
        // The joint product used by verification equals the two products added.
        let s = scalar("5a46142ca0e96476629f14b39d26fb95f55a34149cb7b828abd005a09bedb806");
        let k = scalar("9a0907adb05a2d34a9204065880807e59342adb3f3f4c70bafd0fe27a28fd804");
        let joint = Point::mul_base_plus(&s, &k, &p1);
        let separate = Point::mul_base(&s).add(&Point::mul_base_plus(&U256([0; 4]), &k, &p1));
        assert_eq!(joint.to_bytes(), separate.to_bytes());
        // Which is [s + k]B when P = B.
        let sum = U256::select(
            &(s.wrapping_add(k)).wrapping_sub(L),
            &s.wrapping_add(k),
            (!(s.wrapping_add(k)).lt(L)) as u64,
        );
        assert_eq!(
            Point::mul_base_plus(&s, &k, &BASE).to_bytes(),
            Point::mul_base(&sum).to_bytes()
        );
    }

    /// Host timing, printed with `--nocapture`. A report, not an assertion.
    #[test]
    fn timing_report() {
        let f = fixture();
        let n = 50;
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(sign(&f.sk, &f.msg));
        }
        let sign_us = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(verify(&f.vk, &f.msg, &f.sig).is_ok());
        }
        let verify_us = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);
        let kib = xof(b"csfl-ed25519-timing", 1024);
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(sha512(&kib));
        }
        let sha512_us = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(crate::hash::sha256(&kib));
        }
        let sha256_us = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(VerifyingKey::from(&f.sk));
        }
        let keygen_us = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);
        std::println!(
            "host timing: sign {sign_us:.0} us, verify {verify_us:.0} us (1-byte message), \
             key derivation {keygen_us:.0} us, sha512 {sha512_us:.1} us/KiB, sha256 {sha256_us:.1} us/KiB"
        );
    }
}
