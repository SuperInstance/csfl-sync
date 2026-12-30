# Bare-metal bring-up notes (nRF52 class)

The core crate cross-compiles for `thumbv7em-none-eabihf` (Cortex-M4F:
nRF52840, nRF52833, STM32WB) and `riscv32imc-unknown-none-elf` (ESP32-C6
class). It needs no allocator, no RTIC, no HAL — only `core`.

This page is a **plan, not a report**: no run on real silicon has been done
yet. Register names are given because they are stable across the nRF52 family;
**take offsets from the `nrf-pac` crate or the product specification**, not
from memory.

## Memory budget (nRF52840, 256 KiB RAM)

| Component | `NodeMedium` + `DecoderPool<64, 1, 192, 4>` |
|---|---:|
| Lattice store: 64 cells × (64 B value + 32 B metadata) | ~6 KiB |
| Object store: 4 × (4 KiB + 16 B) | ~16 KiB |
| Decoder pool: 4 × 64 × (192 B + 8 B mask + 1) | ~52 KiB |
| Degree table (`MAX_K = 64`) | 256 B |
| TX buffer | 260 B |
| **Total** | **~75 KiB** |

`NodeSmall` + `DecoderPool<16, 1, 128, 2>` fits in ~8 KiB for an nRF52810.
`Decoder::<K, W, B>::size_bytes()` reports the exact decoder size at compile
time.

## Radio configuration for Coded PHY S=8

The RADIO peripheral is driven directly; no SoftDevice is required for
advertising-only operation.

| Register | Value | Note |
|---|---|---|
| `MODE` | `Ble_LR125Kbit` | Coded PHY, S=8, 125 kb/s. Verify the enum value in `nrf-pac`. |
| `TXPOWER` | `Pos8dBm` (or max allowed regionally) | Coded PHY range comes from sensitivity, not power. |
| `FREQUENCY` | 0, 1, or 2 (2402, 2404, 2408 MHz) | Advertising channels 37/38/39. Extended advertising uses a data channel for the aux packet; a scanner must scan on coded PHY. |
| `PACKETPTR` | address of the TX/RX buffer | Buffer must be in RAM (EasyDMA cannot read flash). |
| `BASE0` / `PREFIX0` | BLE advertising access address `0x8E89BED6` | The radio sends one prefix byte, then the four base bytes least-significant first. For the air bytes `8E 89 BE D6` that is `PREFIX0 = 0x8E`, `BASE0 = 0x89BED600`. **Verify the byte order against the product specification's RADIO chapter before relying on it.** |
| `TXADDRESS` / `RXADDRESS` | 0 | Use logical address 0. |
| `CRCCNF` | 3 bytes, all addresses | `CRCPOLY = 0x0000065B` (BLE CRC polynomial). The link CRC is *in addition to* the CSFL CRC-16 trailer; keep both. |
| `SHORTS` | `READY_START \| END_DISABLE` | Hardware starts TX/RX when ready and disables the radio on END without CPU involvement. |
| `PCNF0` / `PCNF1` | 8-bit length, little-endian, no whitening by the RADIO (BLE applies whitening in hardware — confirm) | Max payload 255. |

Sequence per frame:

```
write PACKETPTR = &buf
write TASKS_TXEN = 1            // radio ramps up (≈ 140 µs on coded PHY)
wait EVENTS_READY                // or use SHORTS to start automatically
   → TASKS_START fires via SHORTS
wait EVENTS_END                  // frame fully transmitted
read CRCSTATUS (RX only)         // link CRC ok → RxMeta.link_crc_ok
```

A 227-byte CSFL frame on S=8 occupies ~15 ms of airtime. At a 250 ms transmit
interval that is a 6 % duty cycle — well within BLE's limits but enough to
matter for energy (see `docs/RADIO.md`).

## Timing and jitter

Drive the transmit schedule from a hardware timer (`TIMER0` compare events
routed through PPI to `TASKS_TXEN` is the zero-jitter path), and **add a random
0–10 ms `advDelay` per frame** — the Bluetooth spec requires it for advertising,
and the simulator shows why: without it, two nodes whose periods overlap never
hear each other. `SplitMix64::now_ms()`-seeded jitter is sufficient.

## Receiving

Scan on coded PHY on channels 37/38/39. The RADIO peripheral writes the
received PDU at `PACKETPTR`; the first two bytes are the BLE header (length in
the low 5 bits), then the payload. Hand `payload[..len]` and
`link_crc_ok = CRCSTATUS` to `Node::handle_frame`.

Extended advertising frames arrive as a `ADV_EXT_IND` on 37/38/39 followed by
the `AUX_ADV_IND` on a data channel. The simulator and CLI treat one CSFL frame
= one PDU; mapping that onto extended-advertising chaining (254 bytes per
aux PDU, up to 1,650 chained) is driver work.

## A `RadioTransport` sketch

```rust
struct NrfRadio { /* TIMER, RADIO, buffer */ }

impl RadioTransport for NrfRadio {
    fn send(&mut self, frame: &[u8]) -> Result<u64, SendError> {
        if frame.len() > 227 { return Err(SendError::TooLong { len: frame.len(), max: 227 }); }
        // BLE header: length in low 5 bits, TX_ADD/RX_ADD = 0
        self.buf[0] = frame.len() as u8;
        self.buf[1] = 0;
        self.buf[2..2 + frame.len()].copy_from_slice(frame);
        // tx_start(); wait END;   (PPI/TASKS as above)
        Ok(self.profile().airtime_us(frame.len()))
    }
    fn poll_rx(&mut self, buf: &mut [u8]) -> Option<(usize, RxMeta)> {
        // if EVENTS_END && CRCSTATUS: len = buf[0] & 0x1F; copy payload out
        None
    }
    fn now_ms(&mut self) -> u64 { self.timer_ms }
    fn profile(&self) -> LinkProfile { BLE_EXT_ADV_LR }
}
```

## What to verify first on hardware

1. Airtime of a 227-byte frame on S=8 (expect ~15 ms; the model says
   `118 + 232 × 64 µs`).
2. That two boards with fixed 250 ms periods and **no** jitter can be deaf to
   each other, and that 0–10 ms jitter fixes it.
3. Real range and loss at that range; feed the measured numbers into
   `SimConfig.loss` and re-run the sweeps.
