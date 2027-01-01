//! Hardware abstraction: the transport trait, receive metadata, and a
//! lock-free SPSC ring for zero-copy radio/DMA hand-off.

/// Metadata a radio can attach to a received frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RxMeta {
    /// Received signal strength, dBm (0 if unknown).
    pub rssi_dbm: i8,
    /// Signal-to-noise ratio, dB (0 if unknown; LoRa radios report it).
    pub snr_db: i8,
    /// Link-layer CRC passed. When false the frame is garbage and must be
    /// dropped; the node still counts it for link-quality tracking.
    pub link_crc_ok: bool,
    /// Radio channel the frame arrived on.
    pub channel: u8,
    /// Link-layer peer address (BLE `AdvA`, a MAC, …) when the radio knows it.
    pub peer: Option<u64>,
}

impl RxMeta {
    /// Metadata for a clean frame with no signal information.
    pub const GOOD: RxMeta = RxMeta {
        rssi_dbm: 0,
        snr_db: 0,
        link_crc_ok: true,
        channel: 0,
        peer: None,
    };
}

/// Why a transmission was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// Radio queue is full; retry later.
    Busy,
    /// Radio is not in a state that can transmit.
    NotReady,
    /// Frame is longer than the link's SDU.
    /// Frame exceeds the link's SDU.
    TooLong {
        /// Frame length.
        len: usize,
        /// Link SDU.
        max: usize,
    },
}

/// A radio or virtual transport carrying CSFL frames.
///
/// Implementations: a bare-metal BLE/LoRa driver, a Linux HCI or serial
/// bridge, or an in-memory simulator. Frames are opaque byte slices here; the
/// protocol layer handles framing.
pub trait RadioTransport {
    /// Queue a frame for transmission. Returns the airtime the radio expects
    /// to consume, in microseconds, so callers can keep an
    /// [`AirtimeBudget`](crate::energy::AirtimeBudget) without knowing the PHY.
    fn send(&mut self, frame: &[u8]) -> Result<u64, SendError>;

    /// Poll for a received frame. Copies at most `buf.len()` bytes and
    /// returns the length and metadata, or `None` if nothing is pending.
    fn poll_rx(&mut self, buf: &mut [u8]) -> Option<(usize, RxMeta)>;

    /// Monotonic wall clock in milliseconds. Used only to stamp HLCs and
    /// drive budgets; it need not be synchronized across nodes.
    fn now_ms(&mut self) -> u64;

    /// The link this radio speaks.
    fn profile(&self) -> crate::link::LinkProfile;
}

/// A lock-free single-producer / single-consumer ring.
///
/// Intended for handing fixed-size frames from a radio DMA interrupt (producer)
/// to the protocol loop (consumer) without a heap or a mutex. `N` must be a
/// power of two; the API is SPSC by contract — exactly one producer and one
/// consumer thread/interrupt context.
#[repr(C, align(64))]
pub struct DmaRing<T, const N: usize> {
    slots: [core::cell::UnsafeCell<core::mem::MaybeUninit<T>>; N],
    /// Next slot to write (producer-owned).
    head: core::sync::atomic::AtomicUsize,
    /// Next slot to read (consumer-owned).
    tail: core::sync::atomic::AtomicUsize,
}

unsafe impl<T: Send, const N: usize> Sync for DmaRing<T, N> {}
unsafe impl<T: Send, const N: usize> Send for DmaRing<T, N> {}

impl<T, const N: usize> DmaRing<T, N> {
    /// An empty ring.
    pub const fn new() -> Self {
        const {
            assert!(
                N.is_power_of_two(),
                "DmaRing capacity must be a power of two"
            )
        };
        Self {
            slots: [const { core::cell::UnsafeCell::new(core::mem::MaybeUninit::uninit()) }; N],
            head: core::sync::atomic::AtomicUsize::new(0),
            tail: core::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[inline]
    const fn mask(idx: usize) -> usize {
        idx & (N - 1)
    }

    /// True if empty (consumer's view).
    pub fn is_empty(&self) -> bool {
        let head = self.head.load(core::sync::atomic::Ordering::Acquire);
        let tail = self.tail.load(core::sync::atomic::Ordering::Acquire);
        Self::mask(head) == Self::mask(tail)
    }

    /// Number of items available to the consumer (approximate from producer side).
    pub fn len(&self) -> usize {
        let head = self.head.load(core::sync::atomic::Ordering::Acquire);
        let tail = self.tail.load(core::sync::atomic::Ordering::Acquire);
        head.wrapping_sub(tail)
    }

    /// Producer: push an item. Returns false if full.
    ///
    /// # Safety contract
    /// Only one producer may call this at a time.
    pub fn push(&self, item: T) -> bool {
        let head = self.head.load(core::sync::atomic::Ordering::Relaxed);
        let next = head.wrapping_add(1);
        if Self::mask(next) == Self::mask(self.tail.load(core::sync::atomic::Ordering::Acquire)) {
            return false;
        }
        // SAFETY: producer owns slot `head`; the consumer cannot be reading it
        // because `tail` has not passed it.
        unsafe {
            (*self.slots[Self::mask(head)].get()).write(item);
        }
        self.head.store(next, core::sync::atomic::Ordering::Release);
        true
    }

    /// Consumer: pop an item, or `None` if empty.
    ///
    /// # Safety contract
    /// Only one consumer may call this at a time.
    pub fn pop(&self) -> Option<T> {
        let tail = self.tail.load(core::sync::atomic::Ordering::Relaxed);
        if Self::mask(tail) == Self::mask(self.head.load(core::sync::atomic::Ordering::Acquire)) {
            return None;
        }
        // SAFETY: the producer published this slot with a Release store to
        // `head`, which we loaded with Acquire above.
        let item = unsafe { (*self.slots[Self::mask(tail)].get()).assume_init_read() };
        self.tail
            .store(tail.wrapping_add(1), core::sync::atomic::Ordering::Release);
        Some(item)
    }
}

impl<T, const N: usize> Default for DmaRing<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_push_pop_wraparound() {
        let ring: DmaRing<u32, 4> = DmaRing::new();
        assert!(ring.is_empty());
        assert!(ring.push(1));
        assert!(ring.push(2));
        assert!(ring.push(3));
        assert!(
            !ring.push(4),
            "full at N-1 items (one slot reserved to distinguish full/empty)"
        );
        assert_eq!(ring.len(), 3);
        assert_eq!(ring.pop(), Some(1));
        assert_eq!(ring.pop(), Some(2));
        assert!(ring.push(4));
        assert!(ring.push(5));
        // Wrapped past the end.
        assert_eq!(ring.pop(), Some(3));
        assert_eq!(ring.pop(), Some(4));
        assert_eq!(ring.pop(), Some(5));
        assert!(ring.pop().is_none());
        assert!(ring.is_empty());
    }

    #[test]
    fn ring_spsc_across_threads() {
        let ring: DmaRing<u64, 16> = DmaRing::new();
        let total = 100_000u64;
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut sent = 0;
                while sent < total {
                    if ring.push(sent) {
                        sent += 1;
                    } else {
                        std::hint::spin_loop();
                    }
                }
            });
            let mut received = 0;
            while received < total {
                if let Some(v) = ring.pop() {
                    assert_eq!(v, received);
                    received += 1;
                } else {
                    std::hint::spin_loop();
                }
            }
        });
    }
}
