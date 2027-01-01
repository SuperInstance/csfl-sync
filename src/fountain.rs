//! Systematic rateless fountain coding over GF(2).
//!
//! # Why fountain coding
//!
//! On a long-range radio, acknowledgements are expensive and the channel is
//! broadcast. A fountain code inverts the usual model: the sender sprays
//! encoded *droplets*, and a receiver reconstructs the object from **any** `k`
//! independent droplets plus a small overhead — regardless of order,
//! duplicates, or which droplets were lost. No back-channel, no ARQ stalls.
//!
//! # This implementation
//!
//! * **Systematic first pass.** Droplet ids `0..k` are the raw blocks. On a
//!   clean link the receiver needs exactly `k` droplets and nothing is wasted.
//! * **Robust Soliton tail.** Ids `>= k` are XORs of a pseudo-random block
//!   subset whose size follows Luby's robust Soliton distribution. The
//!   distribution is computed in **fixed-point integer arithmetic** — there is
//!   no floating point anywhere in this crate — so the encoder on a
//!   FPU-less microcontroller and the decoder on a GPU host derive identical
//!   masks from the same droplet id.
//! * **Pivoted elimination.** The decoder keeps one row per pivot column
//!   (lowest set bit), so `rank` always equals the number of independent rows
//!   held and a decoder can never fill up with dependent rows and stall.
//! * **Content-verified.** A reconstructed body is hashed (SHA-256) and
//!   compared against the object's [`Tag`] before it is handed back.
//!
//! # Sizes
//!
//! Blocks per object are bounded by the const parameter `K` (≤ 1024). The
//! decoder's memory is `K × (B + 8·W)` bytes, where `B` is the row width in
//! bytes and `W = words_for(K)`. Example: `Decoder<256, 4, 192>` uses ~60 KiB
//! and handles objects up to 49,152 bytes.
//!
//! Two limits bound an object body, and both are reported by the error
//! messages: the `u16` length field on the wire caps a body at **65,535
//! bytes** (not 64 KiB), and no object may span more than [`MAX_BLOCKS`]
//! (1024) blocks. The effective ceiling for a link is therefore
//! `min(65_535, 1024 × block_size)` bytes -- 65,535 B at block size 64 and
//! above, but only 8,192 B on `lora-eu868-dr0` (8-byte blocks). Larger
//! payloads are chunked by the application into several objects listed in a
//! manifest object.

use crate::hash::Tag;
use crate::rng::{mix64, Xoshiro128PlusPlus};

/// Hard upper bound on blocks per object.
pub const MAX_BLOCKS: usize = 1024;

/// Number of 64-bit words needed for a mask covering `max_blocks` blocks.
pub const fn words_for(max_blocks: usize) -> usize {
    max_blocks.div_ceil(64)
}

/// Errors from setting up an encoder or decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FountainError {
    /// Object body was empty.
    Empty,
    /// Block size must be at least 1.
    BlockSizeZero,
    /// Object needs more blocks than this configuration supports.
    /// Object needs more blocks than this configuration supports.
    TooManyBlocks {
        /// Blocks the object needs.
        needed: usize,
        /// Blocks this configuration supports.
        max: usize,
    },
    /// Droplet block size exceeds this decoder's row width.
    /// Droplet block size exceeds this decoder's row width.
    BlockTooLarge {
        /// Block size the droplet declared.
        got: usize,
        /// Decoder row width.
        max: usize,
    },
    /// Droplet payload shorter than its declared block size.
    /// Droplet payload shorter than its declared block size.
    ShortDroplet {
        /// Bytes the droplet carried.
        got: usize,
        /// Bytes its block size requires.
        want: usize,
    },
}

impl core::fmt::Display for FountainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FountainError::Empty => f.write_str("empty object"),
            FountainError::BlockSizeZero => f.write_str("block size is zero"),
            FountainError::TooManyBlocks { needed, max } => {
                write!(
                    f,
                    "object needs {needed} blocks but this configuration allows {max} - chunk the object into {max} blocks or fewer, or use a link with larger blocks (object cap here is 1024 x block_size bytes)"
                )
            }
            FountainError::BlockTooLarge { got, max } => {
                write!(f, "droplet block size {got} exceeds decoder width {max}")
            }
            FountainError::ShortDroplet { got, want } => {
                write!(f, "droplet has {got} bytes, expected {want}")
            }
        }
    }
}

/// Outcome of feeding a droplet to a decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ingest {
    /// Dependent on rows already held (duplicate or linear combination).
    Redundant,
    /// A new independent row; carries the new rank.
    Progress(usize),
    /// Rank reached `k`; call `finish`.
    Complete,
}

/// Errors from extracting a decoded body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Not enough droplets yet.
    Incomplete,
    /// Reconstructed body does not hash to the expected tag (corruption,
    /// mixing droplets of two objects, or a forged droplet).
    TagMismatch,
    /// Output buffer smaller than the object length.
    /// Output buffer smaller than the object length.
    BufferTooSmall {
        /// Object length.
        need: usize,
        /// Output buffer length.
        have: usize,
    },
}

/// A bit set over block indices, `W` 64-bit words wide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mask<const W: usize> {
    words: [u64; W],
}

impl<const W: usize> Mask<W> {
    /// A mask with no bits set.
    pub const fn empty() -> Self {
        Self { words: [0; W] }
    }

    #[inline]
    /// Set bit `i`.
    pub fn set(&mut self, i: usize) {
        self.words[i >> 6] |= 1u64 << (i & 63);
    }

    #[inline]
    /// Clear bit `i`.
    pub fn clear(&mut self, i: usize) {
        self.words[i >> 6] &= !(1u64 << (i & 63));
    }

    #[inline]
    /// Is bit `i` set?
    pub fn get(&self, i: usize) -> bool {
        (self.words[i >> 6] >> (i & 63)) & 1 != 0
    }

    /// Lowest set index, or `None` if empty.
    #[inline]
    pub fn lowest(&self) -> Option<usize> {
        for (wi, &w) in self.words.iter().enumerate() {
            if w != 0 {
                return Some(wi * 64 + w.trailing_zeros() as usize);
            }
        }
        None
    }

    #[inline]
    /// True if no bits are set.
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    #[inline]
    /// Number of set bits.
    pub fn count(&self) -> u32 {
        self.words.iter().map(|w| w.count_ones()).sum()
    }

    #[inline]
    /// XOR every bit with `other`.
    pub fn xor_with(&mut self, other: &Self) {
        for (a, b) in self.words.iter_mut().zip(other.words.iter()) {
            *a ^= b;
        }
    }

    /// Set every index in `0..n`.
    pub fn set_range(&mut self, n: usize) {
        for i in 0..n {
            self.set(i);
        }
    }

    /// Iterate set indices in increasing order.
    pub fn iter(&self) -> MaskIter<'_, W> {
        MaskIter {
            mask: self,
            next: 0,
        }
    }
}

/// Iterator over set bit indices.
pub struct MaskIter<'a, const W: usize> {
    mask: &'a Mask<W>,
    next: usize,
}

impl<const W: usize> Iterator for MaskIter<'_, W> {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        let mut i = self.next;
        while i < W * 64 {
            let w = self.mask.words[i >> 6] >> (i & 63);
            if w == 0 {
                i = ((i >> 6) + 1) << 6;
                continue;
            }
            i += w.trailing_zeros() as usize;
            self.next = i + 1;
            return Some(i);
        }
        self.next = W * 64;
        None
    }
}

// ---------------------------------------------------------------------------
// Fixed-point helpers (integer only — part of the wire contract)
// ---------------------------------------------------------------------------

/// ln(2) in Q16.16.
const LN2_Q16: u32 = 45_426;

/// Natural log of a Q16.16 value, returned in Q16.16. Returns 0 for 0.
///
/// Decomposes `x = m·2^e` with `m ∈ [1, 2)` and evaluates
/// `ln(m) = 2·atanh((m−1)/(m+1))` as a series (`|z| ≤ 1/3`, so terms through
/// `z^9` give ~1e-6 relative error). Every operation is integer, so the
/// result is identical on every target.
pub fn ln_q16(x: u32) -> u32 {
    if x == 0 {
        return 0;
    }
    let bits = 32 - x.leading_zeros();
    let e: i64 = bits as i64 - 17;
    let m: u32 = if e >= 0 { x >> e } else { x << (-e) };
    let z: u32 = ((((m - 65_536) as u64) << 16) / ((m + 65_536) as u64)) as u32;
    let z2: u32 = (((z as u64) * (z as u64)) >> 16) as u32;
    let z3: u32 = (((z2 as u64) * (z as u64)) >> 16) as u32;
    let z5: u32 = (((z3 as u64) * (z2 as u64)) >> 16) as u32;
    let z7: u32 = (((z5 as u64) * (z2 as u64)) >> 16) as u32;
    let z9: u32 = (((z7 as u64) * (z2 as u64)) >> 16) as u32;
    let mut s: u64 = z as u64;
    s += (z3 as u64) / 3;
    s += (z5 as u64) / 5;
    s += (z7 as u64) / 7;
    s += (z9 as u64) / 9;
    (e * LN2_Q16 as i64 + (s * 2) as i64) as u32
}

/// Integer square root (exact floor).
pub fn isqrt(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut x = 1u64 << (32 - (n.leading_zeros() / 2)).min(62);
    loop {
        let y = (x + n / x) / 2;
        if y >= x {
            return x;
        }
        x = y;
    }
}

// ---------------------------------------------------------------------------
// Robust Soliton degree distribution
// ---------------------------------------------------------------------------

/// Robust Soliton parameters in Q8 fixed point (`c_q8 = 16` means 0.0625).
///
/// The defaults were chosen by measuring decode overhead across block counts
/// and loss rates (`cargo test --release sweep_params -- --ignored --nocapture`).
/// Encoders and decoders must agree on these; they are part of the wire
/// contract for droplet ids `>= k`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SolitonParams {
    /// Size of the medium-degree "bump". Smaller is more efficient once the
    /// systematic blocks have mostly arrived; larger decodes more reliably
    /// from scratch.
    pub c_q8: u32,
    /// Target failure probability of decoding from `k(1+ε)` droplets.
    pub delta_q8: u32,
}

/// Default distribution parameters (`c = 0.0625`, `δ ≈ 0.0078`).
pub const DEFAULT_PARAMS: SolitonParams = SolitonParams {
    c_q8: 16,    // c = 0.0625
    delta_q8: 2, // δ ≈ 0.0078
};

/// Inverse-CDF of the robust Soliton degree distribution for one block count.
///
/// `cdf[d-1]` is the exclusive upper bound (out of 2^32) of random values that
/// map to degree `d`. Lookup: the first `d` with `cdf[d-1] > r`.
pub struct DegreeTable<const K: usize> {
    cdf: [u32; K],
    k: usize,
}

impl<const K: usize> DegreeTable<K> {
    /// Build the table for `k` blocks (clamped to `K`).
    pub fn new(k: usize, p: SolitonParams) -> Self {
        let k = k.min(K);
        let mut t = Self { cdf: [0; K], k };
        t.rebuild(p);
        t
    }

    /// Blocks in the distribution.
    pub fn k(&self) -> usize {
        self.k
    }

    /// Recompute the table for a different block count.
    pub fn rebuild_for(&mut self, k: usize) {
        self.k = k.min(K);
        self.rebuild(DEFAULT_PARAMS);
    }

    /// Degree for a uniform random `r`.
    pub fn degree_for(&self, r: u32) -> usize {
        for (d, &b) in self.cdf[..self.k].iter().enumerate() {
            if r < b {
                return d + 1;
            }
        }
        self.k
    }

    /// Mean degree in Q16.16 (diagnostics).
    pub fn mean_degree_q16(&self) -> u32 {
        let mut acc: u64 = 0;
        let mut prev: u64 = 0;
        for (d, &b) in self.cdf[..self.k].iter().enumerate() {
            acc += (d as u64 + 1) * (b as u64 - prev);
            prev = b as u64;
        }
        ((acc + (1 << 15)) >> 16) as u32
    }

    /// Derive the block mask of droplet `id` for an object with tag `tag` and
    /// `k` blocks. Deterministic on every platform.
    pub fn mask<const W: usize>(&self, tag: Tag, id: u32, k: usize) -> Mask<W> {
        let mut mask = Mask::<W>::empty();
        if (id as usize) < k {
            mask.set(id as usize);
            return mask;
        }
        let mut rng = Xoshiro128PlusPlus::new(mix64(
            tag.0 ^ (id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15),
        ));
        let degree = self.degree_for(rng.next_u32()).min(k);
        if degree >= k {
            mask.set_range(k);
            return mask;
        }
        if degree * 2 <= k {
            let mut chosen = 0;
            while chosen < degree {
                let i = rng.next_below(k as u32) as usize;
                if !mask.get(i) {
                    mask.set(i);
                    chosen += 1;
                }
            }
        } else {
            // Choose the complement: cheaper when the degree exceeds half of k.
            let mut skip = Mask::<W>::empty();
            let mut chosen = 0;
            while chosen < k - degree {
                let i = rng.next_below(k as u32) as usize;
                if !skip.get(i) {
                    skip.set(i);
                    chosen += 1;
                }
            }
            mask.set_range(k);
            for i in skip.iter() {
                mask.clear(i);
            }
        }
        mask
    }

    fn rebuild(&mut self, p: SolitonParams) {
        let k = self.k;
        if k == 0 {
            return;
        }
        if k == 1 {
            self.cdf[0] = u32::MAX;
            return;
        }
        // All weights in Q32.
        let q32: u64 = 1 << 32;
        let mut w = [0u64; K];
        // Ideal Soliton ρ.
        w[0] = q32 / k as u64;
        for d in 2..=k {
            w[d - 1] = q32 / ((d * (d - 1)) as u64);
        }
        // Robust Soliton τ. R = c · ln(k/δ) · sqrt(k), all Q16.
        let c_q16: u64 = (p.c_q8 as u64) << 8;
        let delta_q16: u64 = ((p.delta_q8 as u64) << 8).max(1);
        // ln_q16 returns two's-complement negatives; widen through i32.
        let ln_delta: i64 = ln_q16(delta_q16.min(u32::MAX as u64) as u32) as i32 as i64;
        // k/δ = k·16/δ_q4  → in Q16: k·65536·16/δ_q4
        let ln_k_over_delta: u64 =
            (ln_q16((k as u32) << 16) as i32 as i64 - ln_delta).max(1) as u64;
        let sqrt_k: u64 = isqrt((k as u64) << 32);
        let big_r_q16: u64 = ((c_q16 * ln_k_over_delta * sqrt_k) >> 32).max(1);
        let k_over_r: usize = ((((k as u64) << 16) / big_r_q16).max(1)) as usize;
        let ln_r_over_delta_q16: u64 =
            (ln_q16(big_r_q16.min(u32::MAX as u64) as u32) as i32 as i64 - ln_delta).max(1) as u64;
        // τ(k/R) = R·ln(R/δ)/k  in Q32:  R_q16·ln_q16 / k
        let tau_peak: u64 = (big_r_q16 * ln_r_over_delta_q16) / k as u64;
        for d in 1..=k {
            let tau = if d < k_over_r {
                // τ(d) = R/(k·d)  in Q32:  R_q16·2^16/(k·d)
                (big_r_q16 << 16) / ((k * d) as u64)
            } else if d == k_over_r {
                tau_peak
            } else {
                0
            };
            w[d - 1] += tau;
        }
        let total: u64 = w[..k].iter().sum();
        let mut acc: u64 = 0;
        for d in 0..k {
            acc += w[d];
            self.cdf[d] = ((acc as u128 * (q32 - 1) as u128) / total as u128) as u32;
        }
        self.cdf[k - 1] = u32::MAX;
    }
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

/// Fountain encoder over an object body.
pub struct Encoder<'a, const W: usize> {
    body: &'a [u8],
    block_size: usize,
    k: usize,
    tag: Tag,
    table: DegreeTable<MAX_BLOCKS>,
}

impl<'a, const W: usize> Encoder<'a, W> {
    /// Create an encoder for `body` split into `block_size` blocks.
    pub fn new(body: &'a [u8], block_size: usize) -> Result<Self, FountainError> {
        if body.is_empty() {
            return Err(FountainError::Empty);
        }
        if block_size == 0 {
            return Err(FountainError::BlockSizeZero);
        }
        let k = body.len().div_ceil(block_size);
        let max = (W * 64).min(MAX_BLOCKS);
        if k > max {
            return Err(FountainError::TooManyBlocks { needed: k, max });
        }
        Ok(Self {
            body,
            block_size,
            k,
            tag: Tag::of(body),
            table: DegreeTable::new(k, DEFAULT_PARAMS),
        })
    }

    /// Like [`new`](Self::new) but with explicit Soliton parameters (used for
    /// tuning; encoders and decoders must agree on them).
    pub fn with_params(
        body: &'a [u8],
        block_size: usize,
        p: SolitonParams,
    ) -> Result<Self, FountainError> {
        let mut e = Self::new(body, block_size)?;
        e.table = DegreeTable::new(e.k, p);
        Ok(e)
    }

    /// Build an encoder when the content tag is already known (e.g. stored
    /// alongside the body), skipping the SHA-256 pass. The caller guarantees
    /// `tag == Tag::of(body)`.
    pub fn with_tag(body: &'a [u8], block_size: usize, tag: Tag) -> Result<Self, FountainError> {
        if body.is_empty() {
            return Err(FountainError::Empty);
        }
        if block_size == 0 {
            return Err(FountainError::BlockSizeZero);
        }
        let k = body.len().div_ceil(block_size);
        let max = (W * 64).min(MAX_BLOCKS);
        if k > max {
            return Err(FountainError::TooManyBlocks { needed: k, max });
        }
        Ok(Self {
            body,
            block_size,
            k,
            tag,
            table: DegreeTable::new(k, DEFAULT_PARAMS),
        })
    }

    /// Number of source blocks.
    pub fn k(&self) -> usize {
        self.k
    }
    /// Block size in bytes.
    pub fn block_size(&self) -> usize {
        self.block_size
    }
    /// Object length in bytes.
    pub fn len(&self) -> usize {
        self.body.len()
    }
    /// True when the object length is zero.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Content tag of the object.
    pub fn tag(&self) -> Tag {
        self.tag
    }

    /// Write droplet `id` into `out` (at least `block_size` bytes) and return
    /// the mask of blocks it covers.
    pub fn droplet(&self, id: u32, out: &mut [u8]) -> Mask<W> {
        let bs = self.block_size;
        let mask = self.table.mask(self.tag, id, self.k);
        out[..bs].fill(0);
        for i in mask.iter() {
            let start = i * bs;
            let end = (start + bs).min(self.body.len());
            for (d, s) in out[..end - start].iter_mut().zip(&self.body[start..end]) {
                *d ^= s;
            }
        }
        mask
    }
}

/// Encode droplet `id` of `body` without constructing an [`Encoder`], using a
/// caller-owned degree table that has been rebuilt for `k = ceil(len / bs)`.
/// Writes `bs` bytes to `out` and returns the block mask. This is the
/// allocation-free path used by [`crate::node::Node`].
pub fn encode_droplet<const W: usize, const KT: usize>(
    body: &[u8],
    block_size: usize,
    tag: Tag,
    id: u32,
    out: &mut [u8],
    table: &DegreeTable<KT>,
) -> Mask<W> {
    let k = body.len().div_ceil(block_size);
    let mask = table.mask(tag, id, k);
    out[..block_size].fill(0);
    for i in mask.iter() {
        let start = i * block_size;
        let end = (start + block_size).min(body.len());
        for (d, s) in out[..end - start].iter_mut().zip(&body[start..end]) {
            *d ^= s;
        }
    }
    mask
}

/// True if `id` is one of the systematic (raw block) droplets.
pub const fn is_systematic(id: u32, k: usize) -> bool {
    (id as usize) < k
}

/// Content tag of a body (convenience re-export).
pub fn content_tag(body: &[u8]) -> Tag {
    Tag::of(body)
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Row<const W: usize, const B: usize> {
    mask: Mask<W>,
    data: [u8; B],
    used: bool,
}

/// Stack-only fountain decoder for objects of up to `K` blocks of up to `B`
/// bytes each. `W` must satisfy `W·64 ≥ K` (use [`words_for`]).
pub struct Decoder<const K: usize, const W: usize, const B: usize> {
    k: usize,
    block_size: usize,
    len: usize,
    tag: Tag,
    table: DegreeTable<K>,
    rows: [Row<W, B>; K],
    rank: usize,
    solved: bool,
    back_done: bool,
}

impl<const K: usize, const W: usize, const B: usize> Decoder<K, W, B> {
    /// Prepare to decode an object of `len` bytes sent in `block_size` blocks
    /// with content tag `tag`.
    pub fn new(len: usize, block_size: usize, tag: Tag) -> Result<Self, FountainError> {
        if len == 0 {
            return Err(FountainError::Empty);
        }
        if block_size == 0 {
            return Err(FountainError::BlockSizeZero);
        }
        if block_size > B {
            return Err(FountainError::BlockTooLarge {
                got: block_size,
                max: B,
            });
        }
        let k = len.div_ceil(block_size);
        if k > K {
            return Err(FountainError::TooManyBlocks { needed: k, max: K });
        }
        Ok(Self {
            k,
            block_size,
            len,
            tag,
            table: DegreeTable::new(k, DEFAULT_PARAMS),
            rows: [const {
                Row {
                    mask: Mask::empty(),
                    data: [0; B],
                    used: false,
                }
            }; K],
            rank: 0,
            solved: false,
            back_done: false,
        })
    }

    /// Like [`new`](Self::new) but with explicit Soliton parameters.
    pub fn with_params(
        len: usize,
        block_size: usize,
        tag: Tag,
        p: SolitonParams,
    ) -> Result<Self, FountainError> {
        let mut d = Self::new(len, block_size, tag)?;
        d.table = DegreeTable::new(d.k, p);
        Ok(d)
    }

    /// Independent rows held so far (0..=k).
    pub fn rank(&self) -> usize {
        self.rank
    }
    /// Blocks in this object.
    pub fn k(&self) -> usize {
        self.k
    }
    /// Object length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }
    /// True when the object length is zero.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Block size in bytes.
    pub fn block_size(&self) -> usize {
        self.block_size
    }
    /// Expected content tag.
    pub fn tag(&self) -> Tag {
        self.tag
    }
    /// True once rank reached `k`; call `finish`.
    pub fn is_complete(&self) -> bool {
        self.solved
    }

    /// Feed one droplet. `data` must be at least `block_size` bytes.
    pub fn ingest(&mut self, id: u32, data: &[u8]) -> Result<Ingest, FountainError> {
        if self.solved {
            return Ok(Ingest::Complete);
        }
        let bs = self.block_size;
        if data.len() < bs {
            return Err(FountainError::ShortDroplet {
                got: data.len(),
                want: bs,
            });
        }
        let mut mask = self.table.mask(self.tag, id, self.k);
        let mut buf = [0u8; B];
        buf[..bs].copy_from_slice(&data[..bs]);

        loop {
            let Some(p) = mask.lowest() else {
                return Ok(Ingest::Redundant);
            };
            if self.rows[p].used {
                mask.xor_with(&self.rows[p].mask);
                xor_bytes(&mut buf, &self.rows[p].data);
            } else {
                self.rows[p].mask = mask;
                self.rows[p].data = buf;
                self.rows[p].used = true;
                self.rank += 1;
                if self.rank == self.k {
                    self.solved = true;
                    return Ok(Ingest::Complete);
                }
                return Ok(Ingest::Progress(self.rank));
            }
        }
    }

    /// Back-substitute, verify the content tag, and write the body to `out`.
    /// Returns the body length. May be called repeatedly once solved.
    pub fn finish(&mut self, out: &mut [u8]) -> Result<usize, DecodeError> {
        if !self.solved {
            return Err(DecodeError::Incomplete);
        }
        if out.len() < self.len {
            return Err(DecodeError::BufferTooSmall {
                need: self.len,
                have: out.len(),
            });
        }
        self.back_substitute();
        let bs = self.block_size;
        for (i, chunk) in out[..self.len].chunks_mut(bs).enumerate() {
            chunk.copy_from_slice(&self.rows[i].data[..chunk.len()]);
        }
        if Tag::of(&out[..self.len]) != self.tag {
            return Err(DecodeError::TagMismatch);
        }
        Ok(self.len)
    }

    /// `rows[p] = block[p] ^ (blocks at higher indices in its mask)`. After
    /// this, `rows[p].data` is block `p`. Idempotent.
    fn back_substitute(&mut self) {
        if self.back_done {
            return;
        }
        for p in (0..self.k).rev() {
            let mask = self.rows[p].mask;
            for q in mask.iter().filter(|&q| q > p) {
                let (lo, hi) = self.rows.split_at_mut(q);
                xor_bytes(&mut lo[p].data, &hi[0].data);
            }
        }
        self.back_done = true;
    }

    /// Memory used by this decoder, in bytes (for budgeting on small MCUs).
    pub const fn size_bytes() -> usize {
        core::mem::size_of::<Self>()
    }
}

#[inline]
fn xor_bytes(dst: &mut [u8], src: &[u8]) {
    let n = dst.len().min(src.len());
    let (d, s) = (&mut dst[..n], &src[..n]);
    let mut i = 0;
    while i + 8 <= n {
        let dv = u64::from_ne_bytes(d[i..i + 8].try_into().unwrap());
        let sv = u64::from_ne_bytes(s[i..i + 8].try_into().unwrap());
        d[i..i + 8].copy_from_slice(&(dv ^ sv).to_ne_bytes());
        i += 8;
    }
    while i < n {
        d[i] ^= s[i];
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Decoder pool
// ---------------------------------------------------------------------------

/// Outcome from a pool ingest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolEvent {
    /// Rank advanced: `(tag, rank, k)`.
    Progress(Tag, usize, usize),
    /// Dependent droplet (duplicate or already-covered combination).
    Redundant,
    /// Object complete; call [`DecoderPool::take_body`] for this tag.
    Complete(Tag),
    /// No free slot even after evicting the least-progressed decoder.
    NoSlot(Tag),
    /// Malformed droplet (bad length / block size) — ignored.
    Malformed,
}

/// A fixed pool of concurrent decoders, so several objects can be in flight on
/// a busy channel without any heap. Completed bodies are finished in place.
pub struct DecoderPool<const K: usize, const W: usize, const B: usize, const N: usize> {
    slots: [Option<Decoder<K, W, B>>; N],
}

impl<const K: usize, const W: usize, const B: usize, const N: usize> DecoderPool<K, W, B, N> {
    /// An empty pool.
    pub fn new() -> Self {
        Self {
            slots: [const { None }; N],
        }
    }

    /// Number of objects currently in flight (including completed, untaken).
    pub fn in_flight(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// A completed body is waiting for [`take_body`](Self::take_body).
    pub fn has_completed(&self) -> bool {
        self.slots.iter().flatten().any(|d| d.is_complete())
    }

    /// Is any decoder already tracking `tag`?
    pub fn is_tracking(&self, tag: Tag) -> bool {
        self.slots.iter().flatten().any(|d| d.tag() == tag)
    }

    /// Feed a droplet for object `tag` (`len` bytes, `block_size` per block).
    pub fn ingest(
        &mut self,
        tag: Tag,
        id: u32,
        len: usize,
        block_size: usize,
        data: &[u8],
    ) -> PoolEvent {
        let mut target = self
            .slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|d| d.tag() == tag));
        if target.is_none() {
            if let Some(free) = self.slots.iter().position(|s| s.is_none()) {
                target = Some(free);
            } else if let Some(victim) = self.least_progressed() {
                // Never evict a completed body that has not been taken.
                if self.slots[victim].as_ref().unwrap().is_complete() {
                    return PoolEvent::NoSlot(tag);
                }
                target = Some(victim);
            } else {
                return PoolEvent::NoSlot(tag);
            }
            match Decoder::new(len, block_size, tag) {
                Ok(d) => self.slots[target.unwrap()] = Some(d),
                Err(_) => return PoolEvent::Malformed,
            }
        }
        let d = self.slots[target.unwrap()].as_mut().unwrap();
        match d.ingest(id, data) {
            Ok(Ingest::Redundant) => PoolEvent::Redundant,
            Ok(Ingest::Progress(r)) => PoolEvent::Progress(tag, r, d.k()),
            Ok(Ingest::Complete) => PoolEvent::Complete(tag),
            Err(_) => PoolEvent::Malformed,
        }
    }

    /// Rank of the decoder for `tag`, if tracked.
    pub fn rank_of(&self, tag: Tag) -> Option<(usize, usize)> {
        self.slots
            .iter()
            .flatten()
            .find(|d| d.tag() == tag)
            .map(|d| (d.rank(), d.k()))
    }

    /// Index of the decoder with the most droplets still needed
    /// (`k − rank`), i.e. the cheapest one to give up on. Never a completed
    /// decoder awaiting `take_body`.
    fn least_progressed(&self) -> Option<usize> {
        let mut best: Option<(usize, usize)> = None; // (remaining, idx)
        for (i, s) in self.slots.iter().enumerate() {
            if let Some(d) = s {
                if d.is_complete() {
                    continue;
                }
                let remaining = d.k() - d.rank();
                if best.is_none_or(|(b, _)| remaining > b) {
                    best = Some((remaining, i));
                }
            }
        }
        best.map(|(_, i)| i)
    }

    /// Finish one completed decoder into `out` and free its slot. Returns the
    /// tag and body length. `Err(tag)` means the body failed its content hash
    /// (the decoder is dropped either way).
    pub fn take_body(&mut self, out: &mut [u8]) -> Result<Option<(Tag, usize)>, Tag> {
        let Some(idx) = self
            .slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|d| d.is_complete()))
        else {
            return Ok(None);
        };
        let mut d = self.slots[idx].take().unwrap();
        match d.finish(out) {
            Ok(n) => Ok(Some((d.tag(), n))),
            Err(_) => Err(d.tag()),
        }
    }

    /// Drop the decoder for `tag` (e.g. after a content-hash failure).
    pub fn drop_object(&mut self, tag: Tag) {
        if let Some(s) = self
            .slots
            .iter_mut()
            .find(|s| s.as_ref().is_some_and(|d| d.tag() == tag))
        {
            *s = None;
        }
    }
}

impl<const K: usize, const W: usize, const B: usize, const N: usize> Default
    for DecoderPool<K, W, B, N>
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SplitMix64;

    fn body_of(len: usize) -> std::vec::Vec<u8> {
        (0..len).map(|i| ((i * 31 + 7) % 251) as u8).collect()
    }

    /// Decode `len` bytes in `bs`-byte blocks, keeping only droplets for which
    /// `keep(id)` holds. Returns `(droplets fed, success)`.
    fn decode_with(
        len: usize,
        bs: usize,
        keep: impl Fn(u32) -> bool,
        budget: u32,
    ) -> (usize, bool) {
        decode_with_params(len, bs, DEFAULT_PARAMS, keep, budget)
    }

    fn decode_with_params(
        len: usize,
        bs: usize,
        p: SolitonParams,
        keep: impl Fn(u32) -> bool,
        budget: u32,
    ) -> (usize, bool) {
        // `Decoder<K, 16, B>` is `K × (8·16 + B + padding)` bytes, so the fixed
        // `K = 1024` instantiation is ~400 KiB. A debug build also materialises
        // `with_params`' return value on the caller's stack, so the peak is a
        // multiple of that — more than a default test stack holds, which is what
        // made this suite abort before 0.2.0. Each case gets the smallest
        // instantiation that fits its blocks and its block size.
        let k = len.div_ceil(bs.max(1));
        if k <= 16 && bs <= 256 {
            decode_at::<16, 256>(len, bs, p, keep, budget)
        } else if k <= 128 && bs <= 128 {
            decode_at::<128, 128>(len, bs, p, keep, budget)
        } else if k <= 256 && bs <= 256 {
            decode_at::<256, 256>(len, bs, p, keep, budget)
        } else if bs <= 64 {
            decode_at::<1024, 64>(len, bs, p, keep, budget)
        } else if bs <= 192 {
            decode_at::<1024, 192>(len, bs, p, keep, budget)
        } else {
            decode_at::<1024, 256>(len, bs, p, keep, budget)
        }
    }

    /// Construct the decoder in its own frame and hand back only the pointer, so
    /// a 1024-row decoder is copied once into the heap instead of sitting in the
    /// test's frame for the whole run.
    fn boxed_decoder<const K: usize, const B: usize>(
        len: usize,
        bs: usize,
        tag: Tag,
        p: SolitonParams,
    ) -> std::boxed::Box<Decoder<K, 16, B>> {
        std::boxed::Box::new(Decoder::<K, 16, B>::with_params(len, bs, tag, p).unwrap())
    }

    fn decode_at<const K: usize, const B: usize>(
        len: usize,
        bs: usize,
        p: SolitonParams,
        keep: impl Fn(u32) -> bool,
        budget: u32,
    ) -> (usize, bool) {
        let body = body_of(len);
        let enc = Encoder::<16>::with_params(&body, bs, p).unwrap();
        let mut dec = boxed_decoder::<K, B>(len, bs, enc.tag(), p);
        let mut buf = [0u8; 256];
        let mut used = 0;
        for id in 0..budget {
            if !keep(id) {
                continue;
            }
            enc.droplet(id, &mut buf);
            used += 1;
            if let Ok(Ingest::Complete) = dec.ingest(id, &buf) {
                break;
            }
        }
        let mut out = std::vec![0u8; len];
        let ok = matches!(dec.finish(&mut out), Ok(n) if n == len && out == body);
        (used, ok)
    }

    fn mean_overhead(
        len: usize,
        bs: usize,
        p: SolitonParams,
        loss_permille: u32,
        trials: u64,
    ) -> f64 {
        let k = (len.div_ceil(bs)) as f64;
        let mut total = 0usize;
        for seed in 1..=trials {
            let mut r = SplitMix64::new(seed * 7919 + loss_permille as u64);
            let kept: std::vec::Vec<bool> = (0..8192)
                .map(|_| r.next_below(1000) >= loss_permille)
                .collect();
            let budget = (8192u32).max(24 * len.div_ceil(bs) as u32);
            let (used, ok) = decode_with_params(len, bs, p, |id| kept[id as usize % 8192], budget);
            assert!(ok, "len={len} bs={bs} loss={loss_permille} seed={seed}");
            total += used;
        }
        total as f64 / trials as f64 / k
    }

    #[test]
    fn lossless_needs_exactly_k_droplets() {
        for (len, bs) in [
            (1usize, 8usize),
            (7, 8),
            (8, 8),
            (9, 8),
            (100, 16),
            (1000, 64),
            (4096, 256),
        ] {
            let k = len.div_ceil(bs);
            let (used, ok) = decode_with(len, bs, |_| true, k as u32);
            assert!(ok, "len {len} bs {bs}");
            assert_eq!(used, k, "len {len} bs {bs}");
        }
    }

    #[test]
    fn survives_50_percent_loss_at_many_sizes() {
        for (len, bs) in [
            (64usize, 8usize),
            (256, 16),
            (1024, 32),
            (4096, 64),
            (6000, 64),
        ] {
            for seed in 1..8u64 {
                let mut r = SplitMix64::new(seed);
                let kept: std::vec::Vec<bool> = (0..4096).map(|_| r.next_below(2) == 0).collect();
                let (used, ok) = decode_with(len, bs, |id| kept[id as usize % 4096], 4096);
                assert!(ok, "len {len} bs {bs} seed {seed} (used {used})");
            }
        }
    }

    #[test]
    fn out_of_order_and_duplicates_are_harmless() {
        let body = body_of(3000);
        let enc = Encoder::<16>::new(&body, 32).unwrap();
        let mut dec = Decoder::<256, 4, 64>::new(3000, 32, enc.tag()).unwrap();
        let mut buf = [0u8; 64];
        let mut order: std::vec::Vec<u32> = (0..enc.k() as u32 + 20).collect();
        order.reverse();
        let mut fed = std::vec::Vec::new();
        for (i, id) in order.into_iter().enumerate() {
            fed.push(id);
            if i % 3 == 0 {
                fed.push(id);
            }
        }
        for id in fed {
            enc.droplet(id, &mut buf);
            let _ = dec.ingest(id, &buf);
        }
        let mut out = std::vec![0u8; 3000];
        assert_eq!(dec.finish(&mut out), Ok(3000));
        assert_eq!(out, body);
        // finish is idempotent
        let mut out2 = std::vec![0u8; 3000];
        assert_eq!(dec.finish(&mut out2), Ok(3000));
        assert_eq!(out2, body);
    }

    #[test]
    fn corrupted_body_is_rejected_by_tag() {
        let body = body_of(500);
        let enc = Encoder::<16>::new(&body, 32).unwrap();
        let mut buf = [0u8; 64];
        let mut dec2 = Decoder::<256, 4, 64>::new(500, 32, enc.tag()).unwrap();
        for id in 0..enc.k() as u32 {
            enc.droplet(id, &mut buf);
            if id == 3 {
                buf[0] ^= 0x01;
            }
            let _ = dec2.ingest(id, &buf);
        }
        let mut out = std::vec![0u8; 500];
        assert_eq!(dec2.finish(&mut out), Err(DecodeError::TagMismatch));
    }

    #[test]
    fn mismatched_parameters_are_rejected() {
        let body = body_of(1000);
        let enc = Encoder::<16>::new(&body, 64).unwrap();
        assert!(matches!(
            Decoder::<4, 1, 64>::new(1000, 64, enc.tag()),
            Err(FountainError::TooManyBlocks { needed: 16, max: 4 })
        ));
        assert!(matches!(
            Decoder::<256, 4, 32>::new(1000, 64, enc.tag()),
            Err(FountainError::BlockTooLarge { got: 64, max: 32 })
        ));
        assert!(matches!(
            Decoder::<256, 4, 64>::new(1000, 0, enc.tag()),
            Err(FountainError::BlockSizeZero)
        ));
        assert!(matches!(
            Encoder::<1>::new(&body_of(5000), 64),
            Err(FountainError::TooManyBlocks {
                needed: 79,
                max: 64
            })
        ));
        assert!(matches!(
            Encoder::<1>::new(b"", 64),
            Err(FountainError::Empty)
        ));
    }

    #[test]
    fn short_droplet_is_rejected() {
        let mut dec = Decoder::<4, 1, 32>::new(64, 32, Tag(1)).unwrap();
        assert_eq!(
            dec.ingest(0, &[0u8; 5]),
            Err(FountainError::ShortDroplet { got: 5, want: 32 })
        );
    }

    #[test]
    fn fixed_point_ln_matches_reference() {
        assert_eq!(ln_q16(65_536), 0);
        let v = ln_q16(131_072);
        assert!((v as i64 - 45_426).abs() <= 1, "ln2 -> {v}");
        let v = ln_q16(655_360);
        assert!((v as i64 - 150_902).abs() <= 6, "ln10 -> {v}");
        assert!((ln_q16(32_768) as i32 as i64 + 45_426).abs() <= 1);
        let v = ln_q16(20_480 << 16);
        assert!((v as i64 - 650_589).abs() <= 8, "ln(20480) -> {v}");
        let v = ln_q16(3_000);
        assert!((v as i32 as i64 + 202_112).abs() <= 6, "ln(0.0458) -> {v}"); // ln(3000/65536) ≈ -3.08367
    }

    #[test]
    fn isqrt_is_exact_for_squares() {
        for i in 0..3000u64 {
            assert_eq!(isqrt(i * i), i);
            assert_eq!(isqrt(i * i + 2 * i), i, "just below next square");
        }
        assert_eq!(isqrt(1 << 32), 1 << 16);
        assert_eq!(isqrt(1024u64 << 32), 32 << 16);
        assert_eq!(isqrt(u64::MAX), u32::MAX as u64);
    }

    #[test]
    fn degree_table_has_the_robust_bump() {
        for k in [8usize, 16, 64, 256, 1024] {
            let t = DegreeTable::<1024>::new(k, DEFAULT_PARAMS);
            let mut hist = [0u32; 1025];
            let mut r = SplitMix64::new(5);
            for _ in 0..50_000 {
                hist[t.degree_for(r.next_u64() as u32)] += 1;
            }
            let mean = t.mean_degree_q16();
            std::eprintln!(
                "k={k}: deg1 {:.1}% deg2 {:.1}% mean {:.2} max-degree {:.2}%",
                100.0 * hist[1] as f64 / 50_000.0,
                100.0 * hist[2] as f64 / 50_000.0,
                mean as f64 / 65536.0,
                100.0 * hist[k] as f64 / 50_000.0
            );
            // Degree 1 and 2 must exist (to start peeling), the mean must be
            // modest, and full-coverage droplets (useless repeats) must be rare.
            assert!(hist[1] > 50, "k={k}: no degree-1 droplets");
            assert!(hist[2] > 500, "k={k}: too few degree-2 droplets");
            assert!(
                mean > 65_536 && mean < 20 * 65_536,
                "k={k} mean degree {mean}"
            );
            assert!(
                (hist[k] as f64) < 500.0,
                "k={k}: too many degree-k droplets {}",
                hist[k]
            );
        }
    }

    #[test]
    fn derive_mask_is_deterministic_and_well_formed() {
        let t = DegreeTable::<256>::new(100, DEFAULT_PARAMS);
        let a = t.mask::<2>(Tag(0xABCD), 150, 100);
        let b = t.mask::<2>(Tag(0xABCD), 150, 100);
        assert_eq!(a, b);
        assert!(!a.is_empty());
        let sys = t.mask::<2>(Tag(7), 5, 100);
        assert_eq!(sys.count(), 1);
        assert!(sys.get(5));
        let c = t.mask::<2>(Tag(0xABCE), 150, 100);
        assert_ne!(a, c);
        // All set bits are < k
        for i in a.iter() {
            assert!(i < 100);
        }
        // High-degree path (complement selection) covers every index when
        // degree == k.
        let t1 = DegreeTable::<256>::new(1, DEFAULT_PARAMS);
        let full = t1.mask::<1>(Tag(1), 1, 1);
        assert!(full.get(0));
    }

    #[test]
    fn pool_completes_and_reports_events() {
        let body = body_of(2000);
        let enc = Encoder::<16>::new(&body, 64).unwrap();
        let mut pool = DecoderPool::<32, 1, 64, 2>::new();
        let mut buf = [0u8; 64];
        let mut got_complete = false;
        for id in 0..enc.k() as u32 {
            enc.droplet(id, &mut buf);
            match pool.ingest(enc.tag(), id, 2000, 64, &buf) {
                PoolEvent::Complete(_) => got_complete = true,
                PoolEvent::Progress(..) | PoolEvent::Redundant => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(got_complete && pool.has_completed());
        let mut out = [0u8; 2000];
        let (tag, n) = pool.take_body(&mut out).unwrap().unwrap();
        assert_eq!((tag, n), (enc.tag(), 2000));
        assert_eq!(&out[..], &body[..]);
        assert!(!pool.has_completed());
        assert_eq!(pool.in_flight(), 0);
        assert!(pool.take_body(&mut out).unwrap().is_none());
    }

    #[test]
    fn pool_evicts_least_progressed_decoder_when_full() {
        let (a, b, c) = (body_of(100), body_of(200), body_of(300));
        let ea = Encoder::<2>::new(&a, 32).unwrap();
        let eb = Encoder::<2>::new(&b, 32).unwrap();
        let ec = Encoder::<2>::new(&c, 32).unwrap();
        let mut pool = DecoderPool::<16, 1, 32, 2>::new();
        let mut buf = [0u8; 32];
        for id in 0..3 {
            ea.droplet(id, &mut buf);
            pool.ingest(ea.tag(), id, 100, 32, &buf);
        }
        eb.droplet(0, &mut buf);
        pool.ingest(eb.tag(), 0, 200, 32, &buf);
        assert_eq!(pool.rank_of(eb.tag()), Some((1, 7)));
        ec.droplet(0, &mut buf);
        assert!(matches!(
            pool.ingest(ec.tag(), 0, 300, 32, &buf),
            PoolEvent::Progress(..)
        ));
        assert!(
            pool.rank_of(eb.tag()).is_none(),
            "least-progressed object must be evicted"
        );
        assert_eq!(pool.rank_of(ea.tag()), Some((3, 4)));
        // Complete `a` and make sure a full pool never evicts a finished body.
        ea.droplet(3, &mut buf);
        assert!(matches!(
            pool.ingest(ea.tag(), 3, 100, 32, &buf),
            PoolEvent::Complete(_)
        ));
        eb.droplet(0, &mut buf);
        // Pool: [a complete, c 1/10]. Evict c (not a).
        assert!(matches!(
            pool.ingest(eb.tag(), 0, 200, 32, &buf),
            PoolEvent::Progress(..)
        ));
        let mut out = [0u8; 100];
        assert!(matches!(pool.take_body(&mut out), Ok(Some((t, 100))) if t == ea.tag()));
    }

    #[test]
    fn pool_reports_malformed_and_no_slot() {
        let mut pool = DecoderPool::<2, 1, 8, 1>::new();
        assert_eq!(
            pool.ingest(Tag(1), 0, 100, 8, &[0; 8]),
            PoolEvent::Malformed
        ); // 13 blocks > 2
        let body = body_of(16);
        let e = Encoder::<1>::new(&body, 8).unwrap();
        let mut buf = [0u8; 8];
        for id in 0..2 {
            e.droplet(id, &mut buf);
            let _ = pool.ingest(e.tag(), id, 16, 8, &buf);
        }
        assert!(pool.has_completed());
        // The only slot holds a completed body nobody has taken: never evicted.
        assert_eq!(
            pool.ingest(Tag(9), 0, 16, 8, &buf),
            PoolEvent::NoSlot(Tag(9))
        );
        // Taking the body frees the slot.
        let mut out = [0u8; 16];
        assert!(matches!(pool.take_body(&mut out), Ok(Some((t, 16))) if t == e.tag()));
        e.droplet(0, &mut buf);
        assert!(matches!(
            pool.ingest(Tag(9), 0, 16, 8, &buf),
            PoolEvent::Progress(Tag(9), 1, 2)
        ));
    }

    #[test]
    fn decoder_size_report() {
        std::eprintln!(
            "Decoder<256,4,192> = {} bytes, Decoder<64,1,192> = {} bytes, Decoder<16,1,128> = {} bytes",
            Decoder::<256, 4, 192>::size_bytes(),
            Decoder::<64, 1, 192>::size_bytes(),
            Decoder::<16, 1, 128>::size_bytes(),
        );
    }

    /// Overhead with the shipped defaults. Run with `--nocapture` to see it.
    ///
    /// The largest case uses 64-byte blocks rather than 192: the decoder's
    /// memory is `K × (8·W + B)` bytes and a debug build copies that return
    /// value several times, so `k = 1024` at `B = 192` needs a raised test
    /// stack. The overhead curve is a function of `k` and the loss rate, not of
    /// the block size, so this keeps the measurement and the default-stack run.
    #[test]
    fn overhead_with_defaults() {
        std::eprintln!(
            "droplets needed / k  (mean over 8 trials), params {:?}",
            DEFAULT_PARAMS
        );
        for &(k, bs) in &[(16usize, 32usize), (64, 64), (256, 192), (1024, 64)] {
            let len = k * bs;
            let mut line = std::format!("  k={k:4}:");
            for &loss in &[0u32, 500, 700, 900] {
                let o = mean_overhead(len, bs, DEFAULT_PARAMS, loss, 8);
                line += &std::format!("  loss {:3}% -> {o:.2}", loss / 10);
                if loss > 0 {
                    assert!(o < 1.3, "k={k} loss={loss} overhead {o:.2} too high");
                }
            }
            std::eprintln!("{line}");
        }
    }

    /// Parameter sweep used to choose [`DEFAULT_PARAMS`]. Ignored by default:
    /// run with `cargo test --release sweep_params -- --ignored --nocapture`.
    ///
    /// `k = 1024` runs at 64-byte blocks for the same reason as
    /// [`overhead_with_defaults`]: the decoder's footprint is `K × (8·W + B)`
    /// and the block size is not what the sweep is measuring.
    #[test]
    #[ignore]
    fn sweep_params() {
        for &(k, bs) in &[(16usize, 32usize), (64, 64), (256, 192), (1024, 64)] {
            let len = k * bs;
            std::eprintln!("--- k={k}");
            for &c in &[8u32, 12, 16, 24, 32] {
                for &d in &[1u32, 2, 4, 8, 16] {
                    let p = SolitonParams {
                        c_q8: c,
                        delta_q8: d,
                    };
                    let a = mean_overhead(len, bs, p, 500, 10);
                    let b = mean_overhead(len, bs, p, 800, 10);
                    std::eprintln!(
                        "  c={:.4} delta={:.4}  loss50% {a:.3}  loss80% {b:.3}",
                        c as f64 / 256.0,
                        d as f64 / 256.0
                    );
                }
            }
        }
    }
}
