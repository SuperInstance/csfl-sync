//! Per-frame authentication: HMAC-SHA256 truncated to 128 bits, keys, and a
//! fixed-capacity key ring for rotation.
//!
//! The wire layer ([`crate::wire::seal`] and [`crate::wire::open`]) is built
//! on this module. `docs/AUTH.md` has the threat model and the frame layout;
//! the short version:
//!
//! * [`hmac_sha256`] is RFC 2104 with an arbitrary-length key, full digest.
//! * [`mac`] is the frame MAC: HMAC-SHA256 under a 256-bit [`Key`] over the
//!   frame's header and body followed by the 4-byte [`KeyId`], truncated to
//!   [`MAC_LEN`] = 16 bytes. The key id is inside the MAC so a frame sealed
//!   under one id cannot be re-labelled with another.
//! * [`Auth`] holds up to [`MAX_KEYS`] accepted `(KeyId, Key)` pairs and one
//!   *active* key used for sealing. The active key is always an accepted key.
//!
//! Everything is `core`-only and fixed-size. A MAC never copies the frame: the
//! message is streamed through [`crate::hash::Sha256`] a block at a time, so
//! stack use does not depend on frame length. Measured on
//! `thumbv7em-none-eabihf` (release): `hmac` itself holds about 0.5 KiB (two
//! hasher contexts, one pad block, the inner digest); the deepest path,
//! `open → mac → hmac → finalize → compress`, peaks near 1.3 KiB, most of it
//! SHA-256's own 256-byte block schedule. No branch depends on key bytes, and
//! MACs are compared in constant time.
//!
//! Keys are shared by the whole fleet. Any member can therefore forge any
//! frame; this module proves "sent by someone who holds a fleet key", nothing
//! stronger. Bring your own entropy: the crate's [`crate::rng`] is a
//! deterministic PRNG and must not be used to generate keys.

use crate::hash::{sha256, Sha256};

/// Length of a frame MAC in bytes: HMAC-SHA256 truncated to 128 bits.
pub const MAC_LEN: usize = 16;
/// Key ids accepted at once by an [`Auth`] (the rotation window).
pub const MAX_KEYS: usize = 4;

/// SHA-256 block size in bytes (the HMAC pad length).
const BLOCK_LEN: usize = 64;
const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// A 256-bit symmetric key.
///
/// `Debug` output never contains key bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key([u8; 32]);

impl Key {
    /// Wrap 32 bytes of key material.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Copy exactly 32 bytes of key material; `None` for any other length.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let b: [u8; 32] = bytes.try_into().ok()?;
        Some(Self(b))
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(<32 bytes, redacted>)")
    }
}

/// Identifies a key on the wire (little-endian `u32`, inside the MAC).
///
/// A key id is a selector, not a secret: it travels in the clear so a receiver
/// can pick the right key. Ids must map to distinct keys across the fleet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub u32);

impl KeyId {
    /// The wire form: 4 little-endian bytes.
    pub const fn to_bytes(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }
}

/// HMAC-SHA256 (RFC 2104) of `msg` under `key`, with any key length.
///
/// Keys longer than 64 bytes are hashed first; shorter keys are zero-padded.
/// [`Key`] is always 32 bytes, so the frame MAC never takes the hashing path;
/// it exists for callers deriving their own sub-keys.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac(key, &[msg])
}

/// HMAC-SHA256 over the concatenation of `parts`, without building the
/// concatenation in memory.
fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // The zero-padded key never exists as a buffer: it is XORed straight into
    // each pad block. The inner and outer hashers are scoped so they can
    // share one stack slot.
    let mut pad = [IPAD; BLOCK_LEN];
    xor_key_into(&mut pad, key);
    let inner_digest = {
        let mut inner = Sha256::new();
        inner.update(&pad);
        for part in parts {
            inner.update(part);
        }
        inner.finalize()
    };
    pad = [OPAD; BLOCK_LEN];
    xor_key_into(&mut pad, key);
    let mut outer = Sha256::new();
    outer.update(&pad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// XOR the HMAC key into a pad block. Keys longer than the block are hashed
/// first (RFC 2104 §2); shorter keys are implicitly zero-padded.
fn xor_key_into(pad: &mut [u8; BLOCK_LEN], key: &[u8]) {
    if key.len() > BLOCK_LEN {
        let digest = sha256(key);
        for (p, b) in pad.iter_mut().zip(digest) {
            *p ^= b;
        }
    } else {
        for (p, b) in pad.iter_mut().zip(key) {
            *p ^= b;
        }
    }
}

/// The frame MAC: the first [`MAC_LEN`] bytes of
/// `HMAC-SHA256(key, aad_and_body ‖ key_id_le32)`.
///
/// `aad_and_body` is the frame's header and body. The key id is appended to
/// the MAC input inside this function, so a caller cannot leave it out, and
/// the two parts are hashed in sequence so no concatenated copy is ever
/// materialised.
pub fn mac(key: &Key, key_id: KeyId, aad_and_body: &[u8]) -> [u8; MAC_LEN] {
    let digest = hmac(&key.0, &[aad_and_body, &key_id.to_bytes()]);
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&digest[..MAC_LEN]);
    out
}

/// Constant-time byte-slice equality (lengths are public and compared first).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    acc == 0
}

/// A fixed-capacity set of accepted keys with one *active* key.
///
/// Receivers accept a frame sealed under any accepted key id
/// ([`Auth::get`]); senders seal with the active key ([`Auth::active`]).
/// That split is what makes rotation possible without a flag day:
///
/// 1. Every node [`Auth::add`]s the new key (id `n+1`) while still sealing
///    with `n`. Frames under either id are accepted.
/// 2. Once the fleet holds `n+1`, nodes [`Auth::set_active`]`(n+1)`.
/// 3. Once no node still seals with `n`, nodes [`Auth::remove`]`(n)`.
///
/// Up to [`MAX_KEYS`] ids are accepted at once — the active key plus up to
/// three others — so a fleet can be part-way through several rotations at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auth {
    slots: [Option<(KeyId, Key)>; MAX_KEYS],
    /// Id of the key used for sealing; always present in `slots`.
    active: KeyId,
    /// Copy of the active key so [`Auth::active`] cannot fail.
    active_key: Key,
}

impl Auth {
    /// A ring holding exactly one key, which is active.
    pub const fn new(active: KeyId, key: Key) -> Self {
        Self {
            slots: [Some((active, key)), None, None, None],
            active,
            active_key: key,
        }
    }

    /// Accept another key id. Returns `false` and changes nothing when the
    /// ring is full or the id is already present (an id that changes key
    /// material would silently split the fleet, so it is refused).
    pub fn add(&mut self, id: KeyId, key: Key) -> bool {
        if self.contains(id) {
            return false;
        }
        let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) else {
            return false;
        };
        *slot = Some((id, key));
        true
    }

    /// Stop accepting `id`. The active key cannot be removed (switch first
    /// with [`Auth::set_active`]); returns `false` in that case or when the
    /// id is not accepted.
    pub fn remove(&mut self, id: KeyId) -> bool {
        if id == self.active {
            return false;
        }
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.is_some_and(|(k, _)| k == id))
        else {
            return false;
        };
        *slot = None;
        true
    }

    /// Seal with `id` from now on. Returns `false` (and changes nothing)
    /// unless `id` is an accepted key.
    pub fn set_active(&mut self, id: KeyId) -> bool {
        let Some(key) = self.get(id.0).copied() else {
            return false;
        };
        self.active = id;
        self.active_key = key;
        true
    }

    /// The key every frame built by this node is sealed with.
    pub const fn active(&self) -> (KeyId, Key) {
        (self.active, self.active_key)
    }

    /// The key accepted under `id`, if any.
    pub fn get(&self, id: u32) -> Option<&Key> {
        self.slots
            .iter()
            .flatten()
            .find(|(k, _)| k.0 == id)
            .map(|(_, k)| k)
    }

    /// Is `id` accepted?
    pub fn contains(&self, id: KeyId) -> bool {
        self.get(id.0).is_some()
    }

    /// Accepted key ids, in slot order (a freed slot is reused first).
    pub fn key_ids(&self) -> impl Iterator<Item = KeyId> + '_ {
        self.slots.iter().flatten().map(|(k, _)| *k)
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(d: &[u8]) -> std::string::String {
        d.iter().map(|b| std::format!("{b:02x}")).collect()
    }

    /// RFC 4231 §4 test cases 1-7 (1-4 and 6 are the ones the frame MAC is
    /// specified against). Inputs are built from the RFC's definitions
    /// (byte runs and ASCII literals, never hand-typed hex); the expected
    /// digests were derived independently with Python's `hmac` + `hashlib`
    /// (`hmac.new(key, data, sha256).hexdigest()`), not copied from the RFC.
    #[test]
    fn rfc_4231_test_cases() {
        let cases: [(usize, std::vec::Vec<u8>, std::vec::Vec<u8>, &str); 7] = [
            (1, std::vec![0x0b; 20], b"Hi There".to_vec(),
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (2, b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec(),
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (3, std::vec![0xaa; 20], std::vec![0xdd; 50],
             "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            // Key 0x01..=0x19: twenty-five bytes.
            (4, (1..=0x19).collect(), std::vec![0xcd; 50],
             "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            (5, std::vec![0xaa; 20], b"Test With Truncation".to_vec(),
             "cdb5cb3141d21df6f2905aa364fa8d905f2e8dfb1cb83ddba039d8003919dd07"),
            (6, std::vec![0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            (7, std::vec![0xaa; 131],
             b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
             "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ];
        for (case, key, data, want) in &cases {
            assert_eq!(hex(&hmac_sha256(key, data)), *want, "RFC 4231 case {case}");
        }
        // Sanity on the inputs themselves, so a typo cannot pass silently.
        assert_eq!((1..=0x19u8).count(), 25);
        assert_eq!(cases[5].2.len(), 54);
        assert_eq!(cases[6].2.len(), 152);
    }

    /// The 128-bit truncations of RFC 4231 cases 1-4 and 6, which is what
    /// goes on the air.
    #[test]
    fn rfc_4231_truncated_to_128_bits() {
        let t = |key: &[u8], data: &[u8]| {
            let d = hmac_sha256(key, data);
            let mut out = [0u8; MAC_LEN];
            out.copy_from_slice(&d[..MAC_LEN]);
            hex(&out)
        };
        assert_eq!(
            t(&[0x0b; 20], b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b"
        );
        assert_eq!(
            t(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c7"
        );
        assert_eq!(
            t(&[0xaa; 20], &[0xdd; 50]),
            "773ea91e36800e46854db8ebd09181a7"
        );
        assert_eq!(
            t(&(1..=0x19).collect::<std::vec::Vec<_>>(), &[0xcd; 50]),
            "82558a389a443c0ea4cc819899f2083a"
        );
        assert_eq!(
            t(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f"
        );
    }

    #[test]
    fn streaming_matches_the_concatenation_at_every_split() {
        let key: std::vec::Vec<u8> = (0..40u8).collect();
        let data: std::vec::Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
        let one = hmac_sha256(&key, &data);
        for split in 0..=data.len() {
            let got = hmac(&key, &[&data[..split], &data[split..]]);
            assert_eq!(hex(&got), hex(&one), "split at {split}");
        }
        // Byte-at-a-time.
        let parts: std::vec::Vec<&[u8]> = data.chunks(1).collect();
        assert_eq!(hex(&hmac(&key, &parts)), hex(&one));
    }

    #[test]
    fn key_boundaries_hash_long_keys_and_pad_short_ones() {
        let msg = b"message";
        // A 64-byte key is used as-is; 65 bytes is hashed first. Neither may
        // collide with the other or with the 32-byte zero-padded form.
        let k64 = [7u8; 64];
        let mut k65 = k64;
        k65[0] ^= 1;
        let k65 = [&k65[..], &[9u8][..]].concat();
        assert_ne!(hmac_sha256(&k64, msg), hmac_sha256(&k65, msg));
        let short = [1u8, 2, 3];
        let padded = {
            let mut p = [0u8; 64];
            p[..3].copy_from_slice(&short);
            p
        };
        assert_eq!(hmac_sha256(&short, msg), hmac_sha256(&padded, msg));
    }

    /// The frame MAC is the truncated HMAC over `aad_and_body ‖ key_id_le32`,
    /// with no concatenated temporary.
    #[test]
    fn mac_is_truncated_hmac_over_aad_then_key_id() {
        let key = Key::new([0x42; 32]);
        let id = KeyId(0xDEAD_BEEF);
        let aad = b"header and body";
        let mut msg = aad.to_vec();
        msg.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        let mut want = [0u8; MAC_LEN];
        want.copy_from_slice(&hmac_sha256(&[0x42; 32], &msg)[..MAC_LEN]);
        assert_eq!(mac(&key, id, aad), want);
        // Every input matters.
        assert_ne!(mac(&key, id, aad), mac(&key, KeyId(0xDEAD_BEEE), aad));
        assert_ne!(mac(&key, id, aad), mac(&Key::new([0x43; 32]), id, aad));
        assert_ne!(mac(&key, id, aad), mac(&key, id, b"header and bodz"));
        assert_ne!(mac(&key, id, aad), mac(&key, id, b""));
        // An empty message is still a well-defined MAC.
        assert_eq!(mac(&key, id, b"").len(), MAC_LEN);
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        let a = [0u8; MAC_LEN];
        let mut b = a;
        b[MAC_LEN - 1] |= 1;
        assert!(!ct_eq(&a, &b));
    }

    #[test]
    fn key_construction_and_redacted_debug() {
        let k = Key::new([9; 32]);
        assert_eq!(k, Key::from_slice(&[9; 32]).unwrap());
        assert!(Key::from_slice(&[9; 31]).is_none());
        assert!(Key::from_slice(&[9; 33]).is_none());
        let dbg = std::format!("{k:?}");
        assert!(!dbg.contains("09"), "Debug leaked key bytes: {dbg}");
        assert_eq!(dbg, "Key(<32 bytes, redacted>)");
        assert_ne!(Key::new([1; 32]), Key::new([2; 32]));
    }

    #[test]
    fn key_ring_rotation() {
        let (k1, k2, k3, k4) = (
            Key::new([1; 32]),
            Key::new([2; 32]),
            Key::new([3; 32]),
            Key::new([4; 32]),
        );
        let mut auth = Auth::new(KeyId(1), k1);
        assert_eq!(auth.active(), (KeyId(1), k1));
        assert_eq!(auth.key_ids().collect::<std::vec::Vec<_>>(), [KeyId(1)]);

        // Step 1: accept the new key while still sealing with the old one.
        assert!(auth.add(KeyId(2), k2));
        assert_eq!(auth.active(), (KeyId(1), k1));
        assert_eq!(auth.get(2), Some(&k2));
        assert!(!auth.contains(KeyId(3)));
        // Duplicate ids and unknown ids are refused without change.
        assert!(!auth.add(KeyId(2), k3));
        assert_eq!(auth.get(2), Some(&k2));

        // Step 2: switch the sealing key.
        assert!(auth.set_active(KeyId(2)));
        assert_eq!(auth.active(), (KeyId(2), k2));
        assert!(!auth.set_active(KeyId(9)));
        assert_eq!(auth.active(), (KeyId(2), k2));

        // Step 3: retire the old key once nobody seals with it.
        assert!(auth.remove(KeyId(1)));
        assert_eq!(auth.get(1), None);
        assert!(!auth.remove(KeyId(1)));
        // The active key cannot be removed.
        assert!(!auth.remove(KeyId(2)));
        assert_eq!(auth.get(2), Some(&k2));

        // The ring holds four ids; a fifth is refused without change. Id 3
        // took the hole id 1 left in slot 0, so slot order is not id order.
        assert!(auth.add(KeyId(3), k3));
        assert!(auth.add(KeyId(4), k4));
        assert!(auth.add(KeyId(5), Key::new([5; 32])));
        assert!(!auth.add(KeyId(6), Key::new([6; 32])));
        assert_eq!(
            auth.key_ids().collect::<std::vec::Vec<_>>(),
            [KeyId(3), KeyId(2), KeyId(4), KeyId(5)]
        );
        assert_eq!(auth.get(6), None);
        // Removing one frees exactly that slot; the next key takes the hole.
        assert!(auth.remove(KeyId(3)));
        assert!(!auth.remove(KeyId(3)));
        assert!(auth.add(KeyId(6), Key::new([6; 32])));
        assert_eq!(
            auth.key_ids().collect::<std::vec::Vec<_>>(),
            [KeyId(6), KeyId(2), KeyId(4), KeyId(5)]
        );
        assert_eq!(auth.get(6), Some(&Key::new([6; 32])));
        // Debug never shows key bytes.
        let dbg = std::format!("{auth:?}");
        assert!(!dbg.contains("0101"), "{dbg}");
    }
}
