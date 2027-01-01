//! Airtime budgets and energy accounting.
//!
//! On a battery node the binding constraint is usually **receive** energy,
//! not bandwidth: a radio that listens all the time on a coded PHY spends
//! eight times the energy per bit of one on 1M PHY, because every packet is
//! eight times longer. These helpers make that cost explicit so schedulers
//! can respect duty-cycle regulations and battery budgets.

/// A sliding-window airtime budget (token bucket refilled by wall time).
///
/// `max_permille` is the fraction of the window that may be spent
/// transmitting: 10 ‰ ≈ the EU 868 MHz 1 % duty cycle.
#[derive(Debug, Clone, Copy)]
pub struct AirtimeBudget {
    window_ms: u64,
    max_permille: u32,
    /// Airtime spent inside the current window, microseconds.
    spent_us: u64,
    window_start_ms: u64,
}

impl AirtimeBudget {
    /// Budget of `max_permille` of every `window_ms` milliseconds.
    pub const fn new(window_ms: u64, max_permille: u32) -> Self {
        Self {
            window_ms,
            max_permille,
            spent_us: 0,
            window_start_ms: 0,
        }
    }

    /// Unlimited budget.
    pub const UNLIMITED: AirtimeBudget = AirtimeBudget {
        window_ms: 1_000,
        max_permille: 0,
        spent_us: 0,
        window_start_ms: 0,
    };

    /// Total airtime allowed per window, microseconds.
    fn allowance_us(&self) -> u64 {
        self.window_ms * 1_000 * self.max_permille as u64 / 1_000
    }

    /// Roll the window forward to `now_ms`.
    fn advance(&mut self, now_ms: u64) {
        if self.max_permille == 0 {
            return;
        }
        if now_ms.saturating_sub(self.window_start_ms) >= self.window_ms {
            self.window_start_ms = now_ms;
            self.spent_us = 0;
        }
    }

    /// Airtime still available at `now_ms`, microseconds.
    pub fn available_us(&mut self, now_ms: u64) -> u64 {
        self.advance(now_ms);
        if self.max_permille == 0 {
            return u64::MAX;
        }
        self.allowance_us().saturating_sub(self.spent_us)
    }

    /// Try to reserve `airtime_us`. Returns false (and reserves nothing) if
    /// the window's allowance would be exceeded.
    pub fn try_spend(&mut self, now_ms: u64, airtime_us: u64) -> bool {
        if self.max_permille == 0 {
            return true;
        }
        self.advance(now_ms);
        if self.spent_us + airtime_us <= self.allowance_us() {
            self.spent_us += airtime_us;
            true
        } else {
            false
        }
    }

    /// Airtime spent in the current window.
    pub fn spent_us(&self) -> u64 {
        self.spent_us
    }
}

/// Accumulates charge drawn by the radio, in milliampere-seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnergyMeter {
    /// Σ current × time, in mA·µs.
    tx_ma_us: u64,
    rx_ma_us: u64,
}

impl EnergyMeter {
    /// A meter starting at zero.
    pub const fn new() -> Self {
        Self {
            tx_ma_us: 0,
            rx_ma_us: 0,
        }
    }

    /// Record a transmission of `airtime_us` at `ma` milliamps.
    pub fn tx(&mut self, airtime_us: u64, ma: u16) {
        self.tx_ma_us = self
            .tx_ma_us
            .saturating_add(airtime_us.saturating_mul(ma as u64));
    }

    /// Record `duration_us` of receiving at `ma` milliamps.
    pub fn rx(&mut self, duration_us: u64, ma: u16) {
        self.rx_ma_us = self
            .rx_ma_us
            .saturating_add(duration_us.saturating_mul(ma as u64));
    }

    /// Transmit charge, in milliampere-seconds.
    pub fn tx_ma_s(&self) -> u64 {
        self.tx_ma_us / 1_000_000
    }

    /// Receive charge, in milliampere-seconds.
    pub fn rx_ma_s(&self) -> u64 {
        self.rx_ma_us / 1_000_000
    }

    /// Total charge, in milliampere-seconds.
    pub fn total_ma_s(&self) -> u64 {
        self.tx_ma_s() + self.rx_ma_s()
    }

    /// Total charge expressed as a fraction of a battery of `capacity_mah`
    /// milliampere-hours, in per-mille of that battery (0 ‰ … 1000 ‰).
    pub fn battery_permille(&self, capacity_mah: u32) -> u32 {
        let cap_ma_s = capacity_mah as u64 * 3600;
        if cap_ma_s == 0 {
            return 0;
        }
        ((self.total_ma_s() * 1_000) / cap_ma_s) as u32
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_respects_duty_cycle_and_refills() {
        // 1% of one hour = 36 s = 36_000_000 us per window.
        let mut b = AirtimeBudget::new(3_600_000, 10);
        assert_eq!(b.allowance_us(), 36_000_000);
        assert!(b.try_spend(0, 20_000_000));
        assert!(b.try_spend(1_000, 16_000_000));
        assert!(!b.try_spend(2_000, 1), "window exhausted");
        assert_eq!(b.spent_us(), 36_000_000);
        // Inside the window nothing refills.
        assert_eq!(b.available_us(3_599_999), 0);
        // Next window: fresh allowance.
        assert_eq!(b.available_us(3_600_000), 36_000_000);
        assert!(b.try_spend(3_600_000, 1));
    }

    #[test]
    fn unlimited_budget_never_blocks() {
        let mut b = AirtimeBudget::UNLIMITED;
        for _ in 0..1_000 {
            assert!(b.try_spend(0, u64::MAX / 2));
        }
        assert_eq!(b.available_us(0), u64::MAX);
    }

    #[test]
    fn energy_totals_and_battery_fraction() {
        let mut e = EnergyMeter::new();
        e.tx(2_465_792, 28); // one max-length SF12 frame at ~28 mA
        e.rx(1_000_000, 10);
        assert_eq!(e.tx_ma_s(), 69); // 2.465792 s * 28 mA = 69.04 mAs
        assert_eq!(e.rx_ma_s(), 10);
        assert_eq!(e.total_ma_s(), 79);
        // 79 mAs out of a 2000 mAh battery ≈ 0.011 ‰ → 0
        assert_eq!(e.battery_permille(2000), 0);
        let mut big = EnergyMeter::new();
        big.tx(3_600_000_000, 1000); // 1 A for an hour (3.6e9 us)
        assert_eq!(big.battery_permille(1000), 1000);
    }
}
