# Choosing and describing a radio

`csfl-sync` does not know what a radio is. It knows two things about a link,
both in a `LinkProfile`:

- **`app_bytes`** — how many CSFL bytes fit in one transmission. This decides
  the droplet block size, how many Index entries fit per frame, and whether a
  Record's value must travel as an object instead.
- **an airtime model** — how many microseconds a frame of `n` bytes occupies.
  With the radio's currents this gives energy; with a duty-cycle limit it gives
  a budget.

Everything else (loss, range, modulation) is the channel's business and is
modelled by the simulator, not the protocol.

## Shipped profiles

| Profile | Radio | App bytes | Droplet block | Full-frame airtime | Raw rate | Duty limit |
|---|---|---:|---:|---:|---:|---:|
| `ble-legacy-adv` | BLE legacy advertising, 1M PHY | 29 | — | 0.31 ms | 1 Mb/s | none |
| `ble-ext-adv` | BLE extended advertising, 1M PHY | 227 | 192 | 1.9 ms | 1 Mb/s | none |
| `ble-ext-adv-lr-s8` | BLE extended advertising, Coded PHY S=8 | 227 | 192 | 15.0 ms | 125 kb/s | none |
| `ble-gatt-lr-s8` | BLE GATT notification, Coded PHY S=8, 247-byte MTU | 244 | 192 | 16.1 ms | 125 kb/s | none |
| `lora-eu868-dr0` | LoRa SF12 / BW125 / CR4:5, CRC | 38 | 8 | 1.97 s | 366 b/s | 1 % |
| `lora-eu868-dr3` | LoRa SF9 / BW125 / CR4:5, CRC | 102 | 64 | 0.55 s | 2.2 kb/s | 1 % |
| `lora-eu868-dr5` | LoRa SF7 / BW125 / CR4:5, CRC | 209 | 128 | 0.33 s | 6.8 kb/s | 1 % |
| `lora-us915-dr2` | LoRa SF10 / BW125 / CR4:5, CRC | 120 | 64 | 1.19 s | 1.2 kb/s | see note |

BLE budgets assume a 2-byte advertising-data structure header. LoRa budgets
assume a LoRaWAN FRMPayload (the regional `M` value minus 13 bytes of header
and MIC). **Verify both against your region, plan and device before relying on
them.** Regional parameters change, and repeater-compatible limits differ.

## Airtime models

**BLE.** The PDU (2-byte header + payload + 3-byte CRC) is sent at the PHY's
symbol rate; the Coded PHY adds an 80-bit preamble and a longer access-address
sequence:

```
airtime_us = preamble_us + (app_bytes + 5) × us_per_byte
us_per_byte = 8 (1M) · 4 (2M) · 16 (S=2) · 64 (S=8)
preamble_us = 40 (uncoded) · 118 (coded)
```

A 227-byte frame on Coded S=8 therefore takes ~15 ms. A 29-byte beacon on
legacy advertising takes 0.3 ms. Coded PHY is **eight times** more expensive per
byte than 1M PHY, in airtime and in receive energy alike.

**LoRa** follows Semtech AN1200.13 §4:

```
T_sym     = 2^SF / BW
T_pream   = (n_pre + 4.25) · T_sym
n_payload = 8 + ceil((8·PL − 4·SF + 28 + 16·CRC − 20·IH) / (4·(SF − 2·DE))) · (CR + 4)
airtime   = (T_pream + n_payload · T_sym)
```

Checked against the reference value for a maximum-length SF12 frame in EU868
(51 bytes → 2.466 s). Low-data-rate optimisation is mandatory for SF11/SF12 at
125 kHz and is enabled in those profiles.

## Which radio?

The simulator runs the *same* fleet, the same write load and the same 250 ms
transmit policy on each radio, with loss fixed at 30 % plus bursts
(`csfl sim-sweep links`). LoRa profiles obey their 1 % duty cycle.

| Link | Nodes converged | State byte-exact | Overhead | Note |
|---|---:|---:|---:|---|
| BLE extended advertising, 1M | 8/8 | 100 % | 58× | fastest convergence |
| BLE extended advertising, Coded S=8 | 8/8 | 100 % | 53× | long range, 8× the airtime of 1M |
| LoRa EU868 DR3 (1 % duty) | 1/8 | 52 % | 97× | budget-limited, not loss-limited |
| LoRa EU868 DR0 (1 % duty) | 1/8 | 14 % | 11× | 18 frames/hour/node |

The arithmetic behind the LoRa rows: the EU 1 % duty cycle allows 36 s of
airtime per hour per node. A DR3 frame takes 0.55 s (~65 frames/hour); a DR0
frame takes 1.97 s (~18 frames/hour). DR0 also leaves only 14 bytes for a
droplet block after the 24-byte header, so objects larger than a couple of
hundred bytes are impractical there. The protocol is not the bottleneck on
those links; the regulatory budget is. If your application needs a few bytes a
minute over many kilometres, LoRa DR0 is a good fit and the load must be sized
to the budget — the simulator's `write_every_ms` is where you check that.

**Guidance**

- **Phones or cheap SoCs at the endpoints, hundreds of metres:** BLE Coded PHY.
  One antenna, no extra radio, and 227-byte frames carry objects efficiently.
- **Node-to-node over kilometres with no infrastructure:** LoRa. Range and
  receive sensitivity win; accept the duty-cycle budget and size the load to it.
- **Both:** run one `Node` with two transports. Call `next_frame` once per
  radio with that radio's profile; the scheduler adapts block sizes and frame
  kinds to each budget. This is how a bridge joins a BLE fleet to a LoRa backhaul.

## Energy

Receive current dominates. An always-on receiver on Coded PHY at ~6 mA draws
~144 mAh per day — **7.3 % of a 2 Ah cell daily**, before transmitting a thing.
The simulator's receive-duty sweep shows the trade-off:

| Receive schedule | Battery per day (2 Ah) | Nodes converged | State byte-exact |
|---|---:|---:|---:|
| always on | 7.3 % | 8/8 | 100 % |
| 10 % duty, random phase | 0.8 % | 1/8 | 80 % |
| 2 % duty, random phase | 0.19 % | 1/8 | 33 % |
| 0.5 % duty, random phase | 0.06 % | 1/8 | 14 % |

Duty cycling with **unsynchronised** phases saves energy and destroys
convergence: a sleeping receiver simply misses frames. The fix is a
synchronised schedule — BLE 5.4 PAwR subevents, or wake windows anchored to a
beacon's `epoch` field — and it is the most important piece of work still to
do. `AirtimeBudget` and `EnergyMeter` in the core crate give you the accounting
to design one.

## Radio driver contract

```rust
pub trait RadioTransport {
    fn send(&mut self, frame: &[u8]) -> Result<u64, SendError>;   // returns airtime in µs
    fn poll_rx(&mut self, buf: &mut [u8]) -> Option<(usize, RxMeta)>;
    fn now_ms(&mut self) -> u64;                                   // monotonic, need not be synced
    fn profile(&self) -> LinkProfile;
}
```

Two obligations for the driver:

1. **Report link-layer CRC status** in `RxMeta::link_crc_ok`. The node drops
   failed frames before parsing and counts them.
2. **Add per-frame random jitter to transmit timing** (0–10 ms is enough). Two
   periodic transmitters whose phases overlap will otherwise never hear each
   other; BLE's mandated `advDelay` exists for exactly this reason.
