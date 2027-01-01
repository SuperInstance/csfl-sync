//! Link profiles: how much fits in a frame, and how long it takes to send.
//!
//! The protocol does not care which radio carries it. What *does* matter is
//! two numbers per link: the **SDU budget** (how many application bytes fit in
//! one transmission) and the **airtime model** (how many microseconds a frame
//! of `n` bytes occupies). Those decide block sizes, how many index entries
//! fit per Index frame, and — with [`crate::energy`] — how much battery each
//! gossip round costs.
//!
//! The BLE numbers assume the CSFL frame is carried in one PDU with a 2-byte
//! AD structure header (`Length` + `Type`). LoRa numbers assume a LoRaWAN
//! FRMPayload budget (`M` minus 13 bytes of LoRaWAN header/MIC). **Verify both
//! against your region and device** before relying on them; regional plans
//! differ.
//!
//! ## CAN FD (`canfd` feature)
//!
//! The optional `canfd` feature adds [`CAN_FD_500K_2M`]: a 64-byte SDU profile
//! matching the frame size of
//! [`bare-lattice`](https://github.com/SuperInstance/bare-lattice)'s 64-byte
//! CAN codec, so a csfl-sync node and a bare-lattice bus can share one wire
//! (fleet research note `grok-l3-crdt-edge-attestation.md` §5, item 2). The
//! airtime model ([`canfd_airtime_us`]) follows the ISO 11898-1:2015 frame
//! format with *worst-case* bit stuffing — deterministic and deliberately
//! pessimistic for duty/energy budgeting; a typical frame is ~25 % shorter.
//! The profile is opt-in and **not** part of [`PROFILES`], so the shipped
//! array keeps its `[LinkProfile; 8]` type; [`profile_by_name`] resolves it
//! when the feature is on.

/// Physical-layer parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phy {
    /// BLE. `s` is the coding: 1 = uncoded (1M/2M), 2 = Coded S=2, 8 = Coded S=8.
    /// `us_per_byte` is 8 for 1M, 4 for 2M, 16 for S=2, 64 for S=8.
    /// BLE PHY. `us_per_byte` is airtime per byte (8 = 1M, 4 = 2M, 16 = S=2, 64 = S=8).
    Ble {
        /// Airtime per byte: 8 (1M), 4 (2M), 16 (S=2), 64 (S=8).
        us_per_byte: u32,
        /// Preamble + access address time.
        preamble_us: u32,
    },
    /// LoRa. `cr` is the coding rate denominator minus 4 (0 → 4/5 … 3 → 4/8).
    Lora {
        /// Spreading factor (7..=12).
        sf: u8,
        /// Bandwidth in Hz (125_000, 250_000, 500_000).
        bw_hz: u32,
        /// Coding rate denominator minus 4 (0 → 4/5 … 3 → 4/8).
        cr: u8,
        /// Link CRC enabled.
        crc: bool,
        /// Implicit (headerless) mode.
        implicit_header: bool,
        /// Preamble length in symbols (typically 8).
        preamble_syms: u8,
        /// Low-data-rate optimization (mandatory for SF11/SF12 at 125 kHz).
        low_data_rate_opt: bool,
    },
    /// CAN FD (feature `canfd`): classic-CAN arbitration rate plus a faster
    /// data phase, per ISO 11898-1:2015.
    #[cfg(feature = "canfd")]
    CanFd {
        /// Nominal (arbitration-phase) bit rate in bit/s (typically 500 kbit/s).
        nominal_bps: u32,
        /// Data-phase bit rate in bit/s (typically 2–8 Mbit/s).
        data_bps: u32,
    },
}

/// Everything the scheduler needs to know about a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkProfile {
    /// Human-readable profile name.
    pub name: &'static str,
    /// Maximum CSFL frame length on this link, in bytes.
    pub app_bytes: u16,
    /// Physical layer parameters.
    pub phy: Phy,
    /// Transmit current, milliamps (rough, for energy estimates).
    pub tx_ma: u16,
    /// Receive current, milliamps.
    pub rx_ma: u16,
    /// Sleep current, microamps.
    pub sleep_ua: u32,
    /// Regulatory duty-cycle limit in per-mille of airtime (0 = unrestricted).
    pub duty_cycle_permille: u16,
}

/// Canonical droplet block sizes, bytes. Senders pick the largest that fits the
/// link; a decoder with row width 192 can decode every size in this table.
pub const BLOCK_SIZES: [usize; 6] = [8, 16, 32, 64, 128, 192];

impl LinkProfile {
    /// Largest canonical block size that fits a Droplet frame on this link.
    pub const fn block_size(&self) -> usize {
        let cap = crate::wire::droplet_capacity(self.app_bytes as usize);
        let mut best = 0;
        let mut i = BLOCK_SIZES.len();
        while i > 0 {
            i -= 1;
            if BLOCK_SIZES[i] <= cap {
                best = BLOCK_SIZES[i];
                break;
            }
        }
        best
    }

    /// Airtime of an `app_bytes`-long CSFL frame, in microseconds.
    pub fn airtime_us(&self, app_bytes: usize) -> u64 {
        match self.phy {
            Phy::Ble {
                us_per_byte,
                preamble_us,
            } => {
                // PDU = 2-byte header + payload + 3-byte CRC, all at the PHY rate.
                preamble_us as u64 + (app_bytes as u64 + 5) * us_per_byte as u64
            }
            Phy::Lora {
                sf,
                bw_hz,
                cr,
                crc,
                implicit_header,
                preamble_syms,
                low_data_rate_opt,
            } => lora_airtime_us(
                sf,
                bw_hz,
                cr,
                crc,
                implicit_header,
                preamble_syms,
                low_data_rate_opt,
                app_bytes,
            ),
            #[cfg(feature = "canfd")]
            Phy::CanFd {
                nominal_bps,
                data_bps,
            } => canfd_airtime_us(nominal_bps, data_bps, app_bytes),
        }
    }

    /// Raw bits per second at the PHY (diagnostics).
    pub const fn raw_bps(&self) -> u32 {
        match self.phy {
            Phy::Ble { us_per_byte, .. } => 8_000_000 / us_per_byte,
            Phy::Lora { sf, bw_hz, .. } => (bw_hz * sf as u32) >> sf,
            #[cfg(feature = "canfd")]
            Phy::CanFd { data_bps, .. } => data_bps,
        }
    }
}

/// LoRa airtime in microseconds, per Semtech AN1200.13 §4.
///
/// `T_sym = 2^SF / BW`
/// `T_preamble = (n_pre + 4.25) · T_sym`
/// `payloadSymbNb = 8 + max(ceil((8·PL − 4·SF + 28 + 16·CRC − 20·IH) / (4·(SF − 2·DE))) · (CR + 4), 0)`
/// `T_payload = payloadSymbNb · T_sym`
#[allow(clippy::too_many_arguments)]
pub const fn lora_airtime_us(
    sf: u8,
    bw_hz: u32,
    cr: u8,
    crc: bool,
    implicit_header: bool,
    preamble_syms: u8,
    low_data_rate_opt: bool,
    payload_len: usize,
) -> u64 {
    let sf = sf as u64;
    let bw = bw_hz as u64;
    let t_sym_us = (1u64 << sf) * 1_000_000 / bw;
    let preamble_us = (preamble_syms as u64 * 4 + 17) * t_sym_us / 4;
    let de = low_data_rate_opt as u64;
    let crc = crc as u64;
    let ih = implicit_header as u64;
    let num = 8 * payload_len as u64 - 4 * sf + 28 + 16 * crc - 20 * ih;
    let den = 4 * (sf - 2 * de);
    let payload_symb = 8 + num.div_ceil(den) * (cr as u64 + 4);
    preamble_us + payload_symb * t_sym_us
}

/// CAN FD airtime in microseconds: a deterministic worst-case-bit-stuffing
/// model of the ISO 11898-1:2015 frame format (11-bit base identifier, BRS
/// set, one frame, no retransmission).
///
/// * Nominal-rate bits: `SOF(1) ID(11) RRS(1) IDE(1) FDF(1) res(1) BRS(1) =
///   17` stuffed-region bits (worst case `⌊(17−1)/4⌋ = 4` stuff bits) plus
///   the never-stuffed tail `ACK slot+delimiter(2) EOF(7) IFS(3) = 12`.
/// * Data-rate bits: `DLC(4) + 8·payload + stuff-count field (6 if payload
///   ≤ 16 else 7) + CRC (17 if payload ≤ 16 else 21)`, worst-case stuffing
///   `⌊(L−1)/4⌋` over that region, plus the 1-bit CRC delimiter.
///
/// Pessimistic by design: duty-cycle and energy budgets computed from it are
/// upper bounds. Frozen by the KAT vectors in this module's tests.
#[cfg(feature = "canfd")]
pub const fn canfd_airtime_us(nominal_bps: u32, data_bps: u32, payload_len: usize) -> u64 {
    let nominal_bits: u64 = 17 + 4 + 12;
    let crc: u64 = if payload_len <= 16 { 17 } else { 21 };
    let stuff_count_field: u64 = if payload_len <= 16 { 6 } else { 7 };
    let l = 4 + 8 * payload_len as u64 + stuff_count_field + crc;
    let data_bits = l + (l - 1) / 4 + 1;
    nominal_bits * 1_000_000 / nominal_bps as u64 + data_bits * 1_000_000 / data_bps as u64
}

/// CAN FD at 500 kbit/s nominal + 2 Mbit/s data, 64-byte SDU — the frame size
/// of `bare-lattice`'s 64-byte CAN codec (feature `canfd`; see the module
/// docs). Current figures are rough transceiver-class estimates (TX ≈ 70 mA,
/// RX ≈ 20 mA, sleep ≈ 5 µA); no regulatory duty cycle applies to a wired bus.
#[cfg(feature = "canfd")]
pub const CAN_FD_500K_2M: LinkProfile = LinkProfile {
    name: "canfd-500k-2m",
    app_bytes: 64,
    phy: Phy::CanFd {
        nominal_bps: 500_000,
        data_bps: 2_000_000,
    },
    tx_ma: 70,
    rx_ma: 20,
    sleep_ua: 5,
    duty_cycle_permille: 0,
};

/// BLE legacy advertising: 31-byte AdvData, 1M PHY. Fits a Beacon only.
pub const BLE_LEGACY_ADV: LinkProfile = LinkProfile {
    name: "ble-legacy-adv",
    app_bytes: 29,
    phy: Phy::Ble {
        us_per_byte: 8,
        preamble_us: 40,
    },
    tx_ma: 5,
    rx_ma: 5,
    sleep_ua: 2,
    duty_cycle_permille: 0,
};

/// BLE extended advertising (non-connectable, non-scannable), 1M PHY.
pub const BLE_EXT_ADV: LinkProfile = LinkProfile {
    name: "ble-ext-adv",
    app_bytes: 227,
    phy: Phy::Ble {
        us_per_byte: 8,
        preamble_us: 40,
    },
    tx_ma: 5,
    rx_ma: 5,
    sleep_ua: 2,
    duty_cycle_permille: 0,
};

/// BLE extended advertising on Coded PHY S=8 (125 kbit/s, ~1 km+ line of sight).
pub const BLE_EXT_ADV_LR: LinkProfile = LinkProfile {
    name: "ble-ext-adv-lr-s8",
    app_bytes: 227,
    phy: Phy::Ble {
        us_per_byte: 64,
        preamble_us: 118,
    },
    tx_ma: 6,
    rx_ma: 6,
    sleep_ua: 2,
    duty_cycle_permille: 0,
};

/// BLE GATT notification on Coded PHY S=8 over a 247-byte MTU.
pub const BLE_GATT_LR: LinkProfile = LinkProfile {
    name: "ble-gatt-lr-s8",
    app_bytes: 244,
    phy: Phy::Ble {
        us_per_byte: 64,
        preamble_us: 118,
    },
    tx_ma: 6,
    rx_ma: 6,
    sleep_ua: 2,
    duty_cycle_permille: 0,
};

/// LoRa EU868 DR0: SF12 / BW125 / CR4:5, CRC on. 51-byte MAC payload
/// (≈38-byte application payload), 1% duty cycle.
pub const LORA_EU868_DR0: LinkProfile = LinkProfile {
    name: "lora-eu868-dr0",
    app_bytes: 38,
    phy: Phy::Lora {
        sf: 12,
        bw_hz: 125_000,
        cr: 1,
        crc: true,
        implicit_header: false,
        preamble_syms: 8,
        low_data_rate_opt: true,
    },
    tx_ma: 28,
    rx_ma: 10,
    sleep_ua: 1,
    duty_cycle_permille: 10,
};

/// LoRa EU868 DR3: SF9 / BW125 / CR4:5. 115-byte MAC payload.
pub const LORA_EU868_DR3: LinkProfile = LinkProfile {
    name: "lora-eu868-dr3",
    app_bytes: 102,
    phy: Phy::Lora {
        sf: 9,
        bw_hz: 125_000,
        cr: 1,
        crc: true,
        implicit_header: false,
        preamble_syms: 8,
        low_data_rate_opt: false,
    },
    tx_ma: 28,
    rx_ma: 10,
    sleep_ua: 1,
    duty_cycle_permille: 10,
};

/// LoRa EU868 DR5: SF7 / BW125 / CR4:5. 222-byte MAC payload.
pub const LORA_EU868_DR5: LinkProfile = LinkProfile {
    name: "lora-eu868-dr5",
    app_bytes: 209,
    phy: Phy::Lora {
        sf: 7,
        bw_hz: 125_000,
        cr: 1,
        crc: true,
        implicit_header: false,
        preamble_syms: 8,
        low_data_rate_opt: false,
    },
    tx_ma: 28,
    rx_ma: 10,
    sleep_ua: 1,
    duty_cycle_permille: 10,
};

/// LoRa US915 DR2: SF10 / BW125 / CR4:5. 133-byte MAC payload, no duty-cycle
/// limit but dwell-time/ Fair Access constraints apply.
pub const LORA_US915_DR2: LinkProfile = LinkProfile {
    name: "lora-us915-dr2",
    app_bytes: 120,
    phy: Phy::Lora {
        sf: 10,
        bw_hz: 125_000,
        cr: 1,
        crc: true,
        implicit_header: false,
        preamble_syms: 8,
        low_data_rate_opt: false,
    },
    tx_ma: 28,
    rx_ma: 10,
    sleep_ua: 1,
    duty_cycle_permille: 0,
};

/// All shipped profiles.
pub const PROFILES: [LinkProfile; 8] = [
    BLE_LEGACY_ADV,
    BLE_EXT_ADV,
    BLE_EXT_ADV_LR,
    BLE_GATT_LR,
    LORA_EU868_DR0,
    LORA_EU868_DR3,
    LORA_EU868_DR5,
    LORA_US915_DR2,
];

/// Look up a profile by name. With the `canfd` feature this also resolves
/// [`CAN_FD_500K_2M`], which is deliberately not part of [`PROFILES`].
pub fn profile_by_name(name: &str) -> Option<LinkProfile> {
    #[cfg(feature = "canfd")]
    if name == CAN_FD_500K_2M.name {
        return Some(CAN_FD_500K_2M);
    }
    PROFILES.iter().copied().find(|p| p.name == name)
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lora_sf12_max_frame_is_about_2_47_seconds() {
        // Reference: Semtech airtime calculator for 51 B, SF12 BW125 CR4/5 CRC, preamble 8.
        let us = lora_airtime_us(12, 125_000, 1, true, false, 8, true, 51);
        assert_eq!(us, 2_465_792);
        assert!((us as i64 - 2_465_800).abs() < 1_000, "{us}");
    }

    #[test]
    fn lora_sf7_short_frame_is_a_few_milliseconds() {
        let us = lora_airtime_us(7, 125_000, 1, true, false, 8, false, 20);
        // T_sym = 2^7/125000 = 1024 us; preamble 12.25 sym = 12544 us;
        // payload = 8 + ceil((160-28+28+16)/28)*5 = 8+7*5 = 43 sym → 44032 us.
        assert_eq!(us, 12_544 + 43 * 1024);
    }

    #[test]
    fn lora_low_data_rate_opt_adds_symbols_as_expected() {
        // With DE the denominator shrinks (SF-2), so the same payload needs more symbols.
        let with = lora_airtime_us(11, 125_000, 1, true, false, 8, true, 30);
        let without = lora_airtime_us(11, 125_000, 1, true, false, 8, false, 30);
        assert!(with > without);
    }

    #[test]
    fn ble_coded_phy_airtime_scales_with_s() {
        let lr = BLE_EXT_ADV_LR.airtime_us(200);
        let fast = BLE_EXT_ADV.airtime_us(200);
        // (200+5) bytes at 8 us/byte = 1640 us + 40 preamble; coded S=8: 205*64 + 118
        assert_eq!(fast, 40 + 205 * 8);
        assert_eq!(lr, 118 + 205 * 64);
        assert!(lr > fast * 7);
    }

    #[test]
    fn block_sizes_fit_every_profile() {
        for p in PROFILES {
            let bs = p.block_size();
            if p.app_bytes as usize >= 24 + BLOCK_SIZES[0] {
                assert!(bs > 0, "{} has no usable block size", p.name);
                assert!(
                    24 + bs <= p.app_bytes as usize,
                    "{} block {} too big",
                    p.name,
                    bs
                );
                assert!(BLOCK_SIZES.contains(&bs));
            }
            assert_eq!(p.block_size(), p.block_size());
        }
        assert_eq!(
            LORA_EU868_DR0.block_size(),
            8,
            "38-byte budget only fits the smallest block"
        );
        assert_eq!(LORA_EU868_DR3.block_size(), 64);
        assert_eq!(BLE_EXT_ADV.block_size(), 192);
        assert_eq!(BLE_LEGACY_ADV.block_size(), 0);
    }

    #[test]
    fn lookup_by_name() {
        assert_eq!(profile_by_name("lora-eu868-dr0"), Some(LORA_EU868_DR0));
        assert_eq!(profile_by_name("nope"), None);
        assert_eq!(
            LORA_EU868_DR0.raw_bps(),
            366,
            "SF12/BW125 raw = 12*125000/4096"
        );
        assert_eq!(BLE_EXT_ADV_LR.raw_bps(), 125_000);
    }

    /// CAN FD KAT vectors for the ISO 11898-1 worst-case-stuffing model:
    ///
    /// * 64 B at 500k/2M: nominal 33 bits → 66 µs; data region L = 4+512+7+21
    ///   = 544, stuff ⌊543/4⌋ = 135, +1 delimiter = 680 bits → 340 µs; total
    ///   406 µs.
    /// * 8 B at 1M/2M: nominal 33 bits → 33 µs; L = 4+64+6+17 = 91, stuff 22,
    ///   +1 = 114 bits → 57 µs; total 90 µs.
    #[cfg(feature = "canfd")]
    #[test]
    fn canfd_airtime_kat_vectors() {
        assert_eq!(canfd_airtime_us(500_000, 2_000_000, 64), 406);
        assert_eq!(canfd_airtime_us(1_000_000, 2_000_000, 8), 90);
        // Zero payload is still a well-defined frame: L = 4+0+6+17 = 27,
        // stuff 6, +1 delimiter = 34 data bits → 17 µs; nominal 33 µs.
        assert_eq!(canfd_airtime_us(1_000_000, 2_000_000, 0), 50);
        // Monotonic in payload, and faster phases are cheaper.
        assert!(
            canfd_airtime_us(500_000, 2_000_000, 64) > canfd_airtime_us(500_000, 2_000_000, 32)
        );
        assert!(
            canfd_airtime_us(500_000, 4_000_000, 64) < canfd_airtime_us(500_000, 2_000_000, 64)
        );
    }

    #[cfg(feature = "canfd")]
    #[test]
    fn canfd_profile_shape() {
        let p = profile_by_name("canfd-500k-2m").expect("canfd profile resolves by name");
        assert_eq!(p, CAN_FD_500K_2M);
        assert_eq!(p.app_bytes, 64, "bare-lattice-compatible 64-byte SDU");
        assert_eq!(
            p.block_size(),
            32,
            "droplet overhead leaves 40 bytes; 32 is the largest canonical block"
        );
        assert_eq!(p.duty_cycle_permille, 0);
        assert_eq!(p.raw_bps(), 2_000_000);
        assert_eq!(p.airtime_us(64), canfd_airtime_us(500_000, 2_000_000, 64));
        // Opt-in: the shipped array keeps its eight radio profiles.
        assert_eq!(PROFILES.len(), 8);
        assert!(!PROFILES.contains(&CAN_FD_500K_2M));
        // A 32-byte-block droplet frame (24 B overhead + 32 B block = 56 B)
        // fits the 64-byte SDU.
        assert!(crate::wire::droplet_capacity(64) >= 32);
    }
}
