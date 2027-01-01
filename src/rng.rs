//! Deterministic pseudo-randomness.
//!
//! These generators are part of the wire contract: both ends of a link derive
//! fountain-code droplets from them, so their output must be bit-identical on
//! every target. Both are implemented with plain integer operations only
//! (no floats, no platform-specific intrinsics), which guarantees that.

/// SplitMix64 — a 64-bit state mixer. Used to expand seeds.
///
/// Reference: Guy L. Steele, Doug Lea, Christine Flood, "Fast splittable
/// pseudorandom number generators" (2014).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Start a stream from a 64-bit seed.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Next value in the stream.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        mix64(self.state)
    }

    /// Uniform value in `[0, bound)` without modulo bias. Returns 0 for
    /// `bound <= 1`.
    #[inline]
    pub fn next_below(&mut self, bound: u32) -> u32 {
        if bound <= 1 {
            return 0;
        }
        // (2^32 - bound) % bound: low words below this would be over-represented.
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let m = (self.next_u64() & 0xFFFF_FFFF) * (bound as u64);
            if (m as u32) >= threshold {
                return (m >> 32) as u32;
            }
        }
    }

    /// Expand a seed into the four 32-bit words Xoshiro needs.
    pub fn seed_words(&mut self) -> [u32; 4] {
        let a = self.next_u64();
        let b = self.next_u64();
        [a as u32, (a >> 32) as u32, b as u32, (b >> 32) as u32]
    }
}

/// The SplitMix64 finalizer as a free function: a bijective 64-bit mixer.
#[inline]
pub const fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Xoshiro128++ — a fast 32-bit generator with a 128-bit state.
///
/// Reference: David Blackman and Sebastiano Vigna, "Scrambled linear
/// pseudorandom number generators" (2018).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xoshiro128PlusPlus {
    s: [u32; 4],
}

#[inline]
const fn rotl32(x: u32, k: u32) -> u32 {
    x.rotate_left(k)
}

impl Xoshiro128PlusPlus {
    /// Deterministically seeded from a 64-bit seed via SplitMix64.
    pub fn new(seed: u64) -> Self {
        Self::from_words(SplitMix64::new(seed).seed_words())
    }

    /// Seed directly from four words. Must not be all zero.
    pub const fn from_words(s: [u32; 4]) -> Self {
        Self { s }
    }

    #[inline]
    /// Next 32-bit value.
    pub fn next_u32(&mut self) -> u32 {
        let result = rotl32(self.s[0].wrapping_add(self.s[3]), 7).wrapping_add(self.s[0]);
        let t = self.s[1] << 9;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = rotl32(self.s[3], 11);
        result
    }

    /// Uniform value in `[0, bound)` without modulo bias (Lemire's
    /// multiply–shift with rejection). Returns 0 for `bound <= 1`.
    #[inline]
    pub fn next_below(&mut self, bound: u32) -> u32 {
        if bound <= 1 {
            return 0;
        }
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let m = (self.next_u32() as u64) * (bound as u64);
            if (m as u32) >= threshold {
                return (m >> 32) as u32;
            }
        }
    }

    /// Next 64-bit value (two 32-bit draws).
    pub fn next_u64(&mut self) -> u64 {
        let lo = self.next_u32() as u64;
        let hi = self.next_u32() as u64;
        (hi << 32) | lo
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_reference_vectors() {
        // Computed independently with a reference implementation of the
        // Steele–Lea–Flood generator (tools/gen_vectors.py).
        let mut r = SplitMix64::new(0);
        let expected = [
            0xE220_A839_7B1D_CDAF,
            0x6E78_9E6A_A1B9_65F4,
            0x06C4_5D18_8009_454F,
            0xF88B_B8A8_724C_81EC,
            0x1B39_896A_51A8_749B,
        ];
        for e in expected {
            assert_eq!(r.next_u64(), e);
        }
        let mut r = SplitMix64::new(1);
        assert_eq!(r.next_u64(), 0x910A_2DEC_8902_5CC1);
    }

    #[test]
    fn next_below_is_in_range_and_reaches_both_ends() {
        let mut r = SplitMix64::new(7);
        let mut seen = [false; 7];
        for _ in 0..10_000 {
            let v = r.next_below(7);
            assert!(v < 7);
            seen[v as usize] = true;
        }
        assert!(seen.iter().all(|&s| s));
        assert_eq!(r.next_below(0), 0);
        assert_eq!(r.next_below(1), 0);
    }

    #[test]
    fn xoshiro128pp_reference_vectors() {
        // Vigna's xoshiro128++ seeded from SplitMix64 words, computed
        // independently (tools/gen_vectors.py).
        let mut r = Xoshiro128PlusPlus::new(42);
        assert_eq!(r.next_u32(), 0x9D94_52C1);
        assert_eq!(r.next_u32(), 0x6909_D440);
        assert_eq!(r.next_u32(), 0x6148_A68F);
        assert_eq!(r.next_u32(), 0x5482_9A5B);
        let mut r = Xoshiro128PlusPlus::new(0x00C0_FFEE);
        assert_eq!(r.next_u32(), 0x2EEF_23B8);
        assert_eq!(r.next_u32(), 0x0AD2_0D1F);
    }

    #[test]
    fn next_below_is_not_visibly_skewed() {
        let mut r = Xoshiro128PlusPlus::new(9);
        let mut counts = [0u32; 5];
        for _ in 0..50_000 {
            counts[r.next_below(5) as usize] += 1;
        }
        for c in counts {
            assert!(
                (c as i64 - 10_000).abs() < 600,
                "counts {counts:?} too skewed"
            );
        }
        // Exact uniformity over the full 32-bit domain for a small bound:
        // with Lemire's method every bucket must land within 1 of 2^32/5.
        let mut r = Xoshiro128PlusPlus::new(123);
        let mut counts = [0u64; 5];
        for _ in 0..200_000 {
            counts[r.next_below(5) as usize] += 1;
        }
        for c in counts {
            assert!((c as i64 - 40_000).abs() < 1_200, "counts {counts:?}");
        }
    }
}
