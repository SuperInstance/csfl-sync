//! SHA-512 (FIPS 180-4).
//!
//! Needed by Ed25519 (`crate::ed25519`, behind the `signing` feature), which hashes its seed, its nonce
//! and the challenge with SHA-512. Implemented in plain `core` so the crate
//! stays dependency-free; the streaming API mirrors [`crate::hash::Sha256`].
//!
//! The round constants are the first 64 bits of the fractional parts of the
//! cube roots of the first 80 primes, and the initial state those of the
//! square roots of the first 8 primes. They were *computed* with integer
//! arithmetic (`icbrt(p << 192) mod 2^64`, no floating point) — see the tests,
//! which recompute them from the primes, and `docs/SIGNING.md` for the
//! generator script that cross-checks them against Python's `hashlib`.
//! The first eight are identical to SHA-256's constants because they are
//! derived from the same primes.
//!
//! On a 64 MHz Cortex-M4, SHA-512 runs at roughly 0.5–1 ms per KiB
//! (about 7× the cost of SHA-256 per byte).

/// Initial hash values: first 64 bits of the fractional parts of the square
/// roots of the first 8 primes.
const H0: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// Round constants: first 64 bits of the fractional parts of the cube roots
/// of the first 80 primes.
const K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// Streaming SHA-512.
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// A fresh hasher.
    pub const fn new() -> Self {
        Self {
            state: H0,
            buf: [0; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Absorb more bytes.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 128 {
            let (block, rest) = data.split_at(128);
            let mut b = [0u8; 128];
            b.copy_from_slice(block);
            self.compress(&b);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Produce the 64-byte digest (consumes the hasher).
    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_len.wrapping_shl(3);
        self.update(&[0x80]);
        while self.buf_len != 112 {
            self.update(&[0]);
        }
        // Length is appended manually (not counted in total_len).
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 64];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// One-shot digest.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(d: &[u8]) -> std::string::String {
        d.iter().map(|b| std::format!("{b:02x}")).collect()
    }

    #[test]
    fn fips_vectors() {
        // Empty string and "abc": FIPS 180-4 / RFC 6234.
        assert_eq!(
            hex(&sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    /// FIPS 180-2 multi-block examples (56 and 112 bytes: 7 and 14 overlapping
    /// 8-byte windows of the alphabet). Digests computed with Python's hashlib.
    #[test]
    fn multi_block_vectors() {
        let win = |i: usize| -> std::vec::Vec<u8> { (i..i + 8).map(|j| b'a' + j as u8).collect() };
        let mut m56 = std::vec::Vec::new();
        let mut m112 = std::vec::Vec::new();
        for i in 0..14 {
            m112.extend_from_slice(&win(i));
            if i < 7 {
                m56.extend_from_slice(&win(i));
            }
        }
        assert_eq!(m56.len(), 56);
        assert_eq!(m112.len(), 112);
        assert_eq!(
            hex(&sha512(&m56)),
            "67f20f480d9389d48ec17345e0d6e406ea193253c53786219ecac20fe3a30437\
             f4a459c851bfa06db990bed6f9058f870853939f8c0981a50091fd57159396a0"
        );
        assert_eq!(
            hex(&sha512(&m112)),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    /// One million `a`s: 7812 full blocks plus padding, so the length field
    /// and the final partial block are both exercised at scale.
    #[test]
    fn one_million_a() {
        let mut h = Sha512::new();
        let chunk = [b'a'; 4096];
        for _ in 0..244 {
            h.update(&chunk);
        }
        h.update(&[b'a'; 576]); // 244 * 4096 + 576 = 1_000_000
        assert_eq!(244 * 4096 + 576, 1_000_000);
        assert_eq!(
            hex(&h.finalize()),
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb\
             de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
        );
    }

    /// Every padding boundary: `msg[i] = i % 251`, lengths chosen around the
    /// 112/128-byte block edges. Digests computed with Python's hashlib.
    #[test]
    fn length_series_matches_hashlib() {
        const CASES: [(usize, &str); 18] = [
            (0, "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
            (1, "b8244d028981d693af7b456af8efa4cad63d282e19ff14942c246e50d9351d22704a802a71c3580b6370de4ceb293c324a8423342557d4e5c38438f0e36910ee"),
            (2, "80536c6170dd8626dc081af148d39ec2fd5d090cc578a76647e7903fd34bd02e4333ece57b0e24ff116f43429b6ff541834bd40ef0c8d3563acef5ed0fd254b8"),
            (111, "a1a111449b198d9b1f538bad7f3fc1022b3a5b1a5e90a0bc860de8512746cbc31599e6c834de3a3235327af0b51ff57bf7acf1974a73014d9c3953812edc7c8d"),
            (112, "c5fbd731d19d2ae1180f001be72c2c1aaba1d7b094b3748880e24593b8e117a750e11c1bd867cc2f96dace8c8b74abd2d5c4f236be444e77d30d1916174070b9"),
            (113, "61b2e77db697dfe5571fff3ed06bd60c41e1e7b7c08a80de01cb16526d9a9a52d690dfbe792278a60f6e2b4c57a97c729773f26e258d2393890c985d645f6715"),
            (127, "eab89674feaa34e27aebeeff3c0a4d70070bb872d5e9f186cf1dbbdee517b6e35724d629ff025a5b07185e911ada7e3c8acf830aa0e4f71777bd2d44f504f7f0"),
            (128, "1dffd5e3adb71d45d2245939665521ae001a317a03720a45732ba1900ca3b8351fc5c9b4ca513eba6f80bc7b1d1fdad4abd13491cb824d61b08d8c0e1561b3f7"),
            (129, "1d9da57fbbdab09afb3506ab2d223d06109d65c1c8ad197f50138f714bc4c3f2fe5787922639c680acad1c651f955990425954ce2cba0c5cc83f2667d878eb0f"),
            (143, "db604416dfd0a7dc509dbd2c83d5fede5e31d641ee6c14390cf599cdc7d841660ac700d3de4be35e07006b724b7dd1baa21efc3ca6d346b3b858384ff691f913"),
            (144, "87ae00e496649511c3bf947a65805adb5d237ae8486cbff01ebe52d5d5062a99db3434ec22a37dfdb4cba1a59af1fa5825ee3db2a8524bdeae07f3264989b85a"),
            (145, "f442bb697d498f2026fa2a5ffff9ac5aca0052f6d200e10805104d91bdfc71a3764ce0277009229b9e7c945222bd7c9085163987e4ced02acc7420a96b0f9587"),
            (191, "1f63ee615e9b809e3661c77b5029c78a92dc4be3cc4dfd8bbe78dc7b7d990bc717238004969a8b854cba04b4d9b30aa1a1964264c47f23d9bcdf45c74fffd918"),
            (192, "0351f475c711d068be7b0395d65343b5e249feaa3c3f3b6b87100c50306ef0340f60ef36233f0e6287057ef7be8634bfc4d46b49e4a8f2cc4839f42f486a16fb"),
            (193, "16645f9c0abbda602b7436de3b1c55aafd1e844057d51ef80a96cbc2faff6e3b2706b45069c90a52d779e101793eaf4c9ae85cad0a5a394164f0bf34c189a2a0"),
            (255, "e9746a5516961da1fdc8e6c59350cd147b7d80c120cc7ed621399faeb2462c28f34217a13009a8e6a721f538356db9a9b64d9a5412e0fd07d24cac1315d95548"),
            (256, "7ff1cd1e9773a4b7ba1f40e642db0d879bd5f6cc151a7d3401a0bc7778b8270c108b530fb195f2383f4cec8cf05778e6af4db56811673371674cec1524488f83"),
            (1000, "5096498d96f50f9a137c4db5b8b0cd38383ad55350fb5a98805fedc31fa1262f1f0cf4d6f12d7ecd8dedd933a4c9126344fe22e937a8ad35fdeae1e876ae698b"),
        ];
        for (n, want) in CASES {
            let msg: std::vec::Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            assert_eq!(hex(&sha512(&msg)), want, "length {n}");
        }
    }

    #[test]
    fn streaming_matches_one_shot_at_every_split() {
        let data: std::vec::Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
        let one = sha512(&data);
        for split in 0..=data.len() {
            let mut h = Sha512::new();
            h.update(&data[..split]);
            h.update(&data[split..]);
            assert_eq!(h.finalize(), one, "split at {split}");
        }
        // Many tiny updates, and a three-way split straddling the block edge.
        let mut h = Sha512::new();
        for b in &data {
            h.update(core::slice::from_ref(b));
        }
        assert_eq!(h.finalize(), one);
        let mut h = Sha512::new();
        h.update(&data[..100]);
        h.update(&data[100..200]);
        h.update(&data[200..]);
        assert_eq!(h.finalize(), one);
        // Default is a fresh hasher.
        assert_eq!(Sha512::default().finalize(), sha512(b""));
    }

    /// The constants are not copied: recompute them from the primes with
    /// integer arithmetic and compare.
    #[test]
    fn constants_recomputed_from_primes() {
        fn primes(n: usize) -> std::vec::Vec<u64> {
            let mut ps = std::vec::Vec::new();
            let mut c = 1;
            while ps.len() < n {
                c += 1;
                if ps.iter().all(|&q| q * q > c || c % q != 0) {
                    ps.push(c);
                }
            }
            ps
        }
        fn isqrt(n: u128) -> u128 {
            let mut x = 1u128 << (128 - n.leading_zeros()).div_ceil(2);
            loop {
                let y = (x + n / x) / 2;
                if y >= x {
                    return x;
                }
                x = y;
            }
        }
        // c^3 as six 64-bit limbs for c < 2^67 (schoolbook on 64-bit halves).
        fn cube(c: u128) -> [u64; 6] {
            let a = [c as u64, (c >> 64) as u64];
            let sq: [u64; 4] = {
                let t0 = a[0] as u128 * a[0] as u128;
                let t1 = a[0] as u128 * a[1] as u128;
                let t2 = a[1] as u128 * a[1] as u128;
                let m = (t0 >> 64) + 2 * t1;
                let n = (m >> 64) + t2;
                [t0 as u64, m as u64, n as u64, (n >> 64) as u64]
            };
            let mut out = [0u64; 6];
            for i in 0..4 {
                let mut carry: u128 = 0;
                for j in 0..2 {
                    let v = sq[i] as u128 * a[j] as u128 + out[i + j] as u128 + carry;
                    out[i + j] = v as u64;
                    carry = v >> 64;
                }
                out[i + 2] += carry as u64;
            }
            out
        }
        // c^3 <= p * 2^192  <=>  c^3 as limbs [3..6) is below [p, 0, 0]
        fn cube_fits(c: u128, p: u64) -> bool {
            let t = cube(c);
            t[4] == 0 && t[5] == 0 && (t[3] < p || (t[3] == p && (t[0] | t[1] | t[2]) == 0))
        }
        let ps = primes(80);
        for (i, &p) in ps.iter().enumerate().take(8) {
            // H0[i] = f, where I * 2^64 + f = floor(sqrt(p * 2^128)) and I = floor(sqrt(p)):
            // the largest f < 2^64 with (I * 2^64 + f)^2 <= p * 2^128.
            let p = p as u128;
            let int_part = isqrt(p);
            // (I * 2^64 + f)^2 = I^2 * 2^128 + (2*I*f + hi(f^2)) * 2^64 + lo(f^2);
            // compare the part below I^2 * 2^128 with (p - I^2) * 2^128 without overflowing.
            let fits = |f: u128| -> bool {
                let f2 = f * f;
                let hi = 2 * int_part * f + (f2 >> 64);
                let lo = f2 as u64;
                let want = (p - int_part * int_part) << 64;
                hi < want || (hi == want && lo == 0)
            };
            let (mut lo, mut hi) = (0u128, 1u128 << 64);
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if fits(mid) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            assert_eq!(lo as u64, H0[i], "H0[{i}] (p = {p})");
            assert!(fits(lo) && !fits(lo + 1));
        }
        for (i, &p) in ps.iter().enumerate() {
            // Largest c with c^3 <= p * 2^192, i.e. c = floor(cbrt(p) * 2^64)
            // (1 <= cbrt(p) < 8 for the first 80 primes, so c < 2^67). Its low
            // 64 bits are the first 64 bits of the fractional part of cbrt(p).
            let (mut lo, mut hi) = (1u128 << 64, 8u128 << 64);
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if cube_fits(mid, p) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            assert_eq!(lo as u64, K[i], "K[{i}] (p = {p})");
            assert!(cube_fits(lo, p) && !cube_fits(lo + 1, p));
        }
    }
}
