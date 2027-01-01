//! Little-endian byte helpers for the wire format.
//!
//! Every integer on the wire is little-endian, written byte-by-byte. There is
//! no `repr(C)` struct casting anywhere in this crate: padding, alignment and
//! endianness never leak onto the air, so an nRF52 (little-endian, 32-bit)
//! and a 64-bit host agree on every byte.

/// A bounded writer over a caller-provided buffer.
#[derive(Debug)]
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

/// The frame did not fit in the supplied buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Truncated;

impl core::fmt::Display for Truncated {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("frame does not fit in buffer")
    }
}

impl<'a> Writer<'a> {
    /// Wrap a buffer for writing.
    pub const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Number of bytes written so far.
    pub const fn len(&self) -> usize {
        self.pos
    }

    /// True if nothing has been written.
    pub const fn is_empty(&self) -> bool {
        self.pos == 0
    }

    /// Bytes still available.
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    /// Write a byte.
    pub fn u8(&mut self, v: u8) -> Result<(), Truncated> {
        let p = self.pos;
        let slot = self.buf.get_mut(p).ok_or(Truncated)?;
        *slot = v;
        self.pos = p + 1;
        Ok(())
    }

    #[inline]
    /// Write a `u16` (little-endian).
    pub fn u16(&mut self, v: u16) -> Result<(), Truncated> {
        self.bytes(&v.to_le_bytes())
    }

    #[inline]
    /// Write a `u32` (little-endian).
    pub fn u32(&mut self, v: u32) -> Result<(), Truncated> {
        self.bytes(&v.to_le_bytes())
    }

    #[inline]
    /// Write a `u64` (little-endian).
    pub fn u64(&mut self, v: u64) -> Result<(), Truncated> {
        self.bytes(&v.to_le_bytes())
    }

    /// Copy a byte slice.
    pub fn bytes(&mut self, src: &[u8]) -> Result<(), Truncated> {
        let end = self.pos.checked_add(src.len()).ok_or(Truncated)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(Truncated)?;
        dst.copy_from_slice(src);
        self.pos = end;
        Ok(())
    }

    /// Append a CRC-16/CCITT-FALSE over everything written so far and advance
    /// past it. Returns the new length.
    pub fn seal_crc16(&mut self) -> Result<usize, Truncated> {
        let n = self.pos;
        let (body, tail) = self.buf.split_at_mut(n);
        let crc = crate::crc::crc16(body);
        tail.get_mut(..2)
            .ok_or(Truncated)?
            .copy_from_slice(&crc.to_le_bytes());
        self.pos = n + 2;
        Ok(self.pos)
    }

    /// Borrow the written region.
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }
}

/// A bounded reader over received bytes.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Wrap a buffer for reading.
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not yet consumed.
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Bytes consumed so far.
    pub const fn position(&self) -> usize {
        self.pos
    }

    #[inline]
    /// Read a byte.
    pub fn u8(&mut self) -> Option<u8> {
        let v = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }

    #[inline]
    /// Read a little-endian `u16`.
    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.array::<2>()?))
    }

    #[inline]
    /// Read a little-endian `u32`.
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.array::<4>()?))
    }

    #[inline]
    /// Read a little-endian `u64`.
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.array::<8>()?))
    }

    #[inline]
    /// Read `N` raw bytes.
    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.pos.checked_add(N)?;
        let src = self.buf.get(self.pos..end)?;
        let mut out = [0u8; N];
        out.copy_from_slice(src);
        self.pos = end;
        Some(out)
    }

    /// Borrow the next `n` bytes.
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let src = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(src)
    }

    /// The rest of the buffer.
    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_reader_roundtrip() {
        let mut buf = [0u8; 32];
        let mut w = Writer::new(&mut buf);
        w.u8(0x12).unwrap();
        w.u16(0x3456).unwrap();
        w.u32(0x789A_BCDE).unwrap();
        w.u64(0x0102_0304_0506_0708).unwrap();
        assert_eq!(w.len(), 15);
        assert_eq!(&w.written()[..3], &[0x12, 0x56, 0x34]);
        let written_len = w.len();

        let mut r = Reader::new(&buf[..written_len]);
        assert_eq!(r.u8(), Some(0x12));
        assert_eq!(r.u16(), Some(0x3456));
        assert_eq!(r.u32(), Some(0x789A_BCDE));
        assert_eq!(r.u64(), Some(0x0102_0304_0506_0708));
        assert_eq!(r.remaining(), 0);
        assert_eq!(r.u8(), None);
    }

    #[test]
    fn writer_truncates_instead_of_panicking() {
        let mut buf = [0u8; 3];
        let mut w = Writer::new(&mut buf);
        assert!(w.u16(1).is_ok());
        assert_eq!(w.u32(2), Err(Truncated));
        assert_eq!(w.len(), 2, "failed write must not advance");
    }
}
