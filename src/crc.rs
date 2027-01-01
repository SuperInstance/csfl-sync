//! CRC-16/CCITT-FALSE — the frame integrity trailer.
//!
//! Parameters: width 16, polynomial 0x1021, init 0xFFFF, no reflection, no
//! final XOR. Check value for `"123456789"` is `0x29B1`.
//!
//! This is a cheap filter against header corruption on store-and-forward
//! relays, not a security mechanism. End-to-end integrity of *content* comes
//! from SHA-256 content addressing (see [`crate::hash`]); an attacker who can
//! forge a CRC can also forge a frame, so the protocol layer needs
//! authentication on top of this (see the security notes in the README).

/// CRC-16/CCITT-FALSE of `data`.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_value() {
        assert_eq!(crc16(b"123456789"), 0x29B1);
        assert_eq!(crc16(b""), 0xFFFF);
        assert_eq!(crc16(b"abc"), 0x514A);
    }

    #[test]
    fn detects_single_bit_flips() {
        let data = b"the quick brown fox";
        let want = crc16(data);
        for i in 0..data.len() * 8 {
            let mut d = data.to_vec();
            d[i / 8] ^= 1 << (i % 8);
            assert_ne!(crc16(&d), want, "flip at bit {i} undetected");
        }
    }

    #[test]
    fn detects_every_two_bit_flip_pattern_in_short_frames() {
        let data = b"csfl-sync frame";
        let want = crc16(data);
        let n = data.len() * 8;
        for i in 0..n {
            for j in i + 1..n {
                let mut d = data.to_vec();
                d[i / 8] ^= 1 << (i % 8);
                d[j / 8] ^= 1 << (j % 8);
                assert_ne!(crc16(&d), want, "2-bit flip at {i},{j} undetected");
            }
        }
    }
}
