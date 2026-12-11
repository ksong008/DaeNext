use alloc::vec::Vec;
use core::mem;
use core::ops::Range;
#[cfg(feature = "std")]
use std::io;

#[cfg(feature = "std")]
use crate::msgs::message::MAX_WIRE_SIZE;

/// Conversion from a slice within a larger buffer into
/// a `Range` offset within.
#[derive(Debug)]
pub(crate) struct Locator {
    bounds: Range<*const u8>,
}

impl Locator {
    #[inline]
    pub(crate) fn new(slice: &[u8]) -> Self {
        Self {
            bounds: slice.as_ptr_range(),
        }
    }

    #[inline]
    pub(crate) fn locate(&self, slice: &[u8]) -> Range<usize> {
        let bounds = slice.as_ptr_range();
        debug_assert!(self.fully_contains(slice));
        let start = bounds.start as usize - self.bounds.start as usize;
        let len = bounds.end as usize - bounds.start as usize;
        Range {
            start,
            end: start + len,
        }
    }

    #[inline]
    pub(crate) fn fully_contains(&self, slice: &[u8]) -> bool {
        let bounds = slice.as_ptr_range();
        bounds.start >= self.bounds.start && bounds.end <= self.bounds.end
    }
}

/// Conversion from a `Range` offset to the original slice.
pub(crate) struct Delocator<'b> {
    slice: &'b [u8],
}

impl<'b> Delocator<'b> {
    #[inline]
    pub(crate) fn new(slice: &'b [u8]) -> Self {
        Self { slice }
    }

    #[inline]
    pub(crate) fn slice_from_range(&'_ self, range: &Range<usize>) -> &'b [u8] {
        // safety: this unwrap is safe so long as `range` came from `locate()`
        // for the same buffer
        self.slice.get(range.clone()).unwrap()
    }

    #[inline]
    pub(crate) fn locator(self) -> Locator {
        Locator::new(self.slice)
    }
}

/// Reordering the underlying buffer based on ranges.
pub(crate) struct Coalescer<'b> {
    slice: &'b mut [u8],
}

impl<'b> Coalescer<'b> {
    #[inline]
    pub(crate) fn new(slice: &'b mut [u8]) -> Self {
        Self { slice }
    }

    #[inline]
    pub(crate) fn copy_within(&mut self, from: Range<usize>, to: Range<usize>) {
        debug_assert!(from.len() == to.len());
        debug_assert!(self.slice.get(from.clone()).is_some());
        debug_assert!(self.slice.get(to.clone()).is_some());
        self.slice.copy_within(from, to.start);
    }

    #[inline]
    pub(crate) fn delocator(self) -> Delocator<'b> {
        Delocator::new(self.slice)
    }
}

/// Accounting structure tracking progress in parsing a single buffer.
#[derive(Clone, Debug)]
pub(crate) struct BufferProgress {
    /// Prefix of the buffer that has been processed so far.
    ///
    /// `processed` may exceed `discard`, that means we have parsed
    /// some buffer, but are still using it.  This happens due to
    /// in-place decryption of incoming records, and in-place
    /// reassembly of handshake messages.
    ///
    /// 0 <= processed <= len
    processed: usize,

    /// Prefix of the buffer that can be removed.
    ///
    /// If `discard` exceeds `processed`, that means we are ignoring
    /// data without processing it.
    ///
    /// 0 <= discard <= len
    discard: usize,
}

impl BufferProgress {
    pub(super) fn new(processed: usize) -> Self {
        Self {
            processed,
            discard: 0,
        }
    }

    #[inline]
    pub(crate) fn add_discard(&mut self, discard: usize) {
        self.discard += discard;
    }

    #[inline]
    pub(crate) fn add_processed(&mut self, processed: usize) {
        self.processed += processed;
    }

    #[inline]
    pub(crate) fn take_discard(&mut self) -> usize {
        // the caller is about to discard `discard` bytes
        // from the front of the buffer.  adjust `processed`
        // down by the same amount.
        self.processed = self
            .processed
            .saturating_sub(self.discard);
        mem::take(&mut self.discard)
    }

    #[inline]
    pub(crate) fn processed(&self) -> usize {
        self.processed
    }
}

#[derive(Default, Debug)]
pub(crate) struct DeframerVecBuffer {
    /// Buffer of data read from the socket, in the process of being parsed into messages.
    ///
    /// For buffer size management, checkout out the [`DeframerVecBuffer::prepare_read()`] method.
    buf: Vec<u8>,

    /// What size prefix of `buf` is used.
    used: usize,

    #[cfg(feature = "std")]
    reuse_read_buffer: bool,
}

impl DeframerVecBuffer {
    /// Discard `taken` bytes from the start of our buffer.
    pub(crate) fn discard(&mut self, taken: usize) {
        #[allow(clippy::comparison_chain)]
        if taken < self.used {
            /* Before:
             * +----------+----------+----------+
             * | taken    | pending  |xxxxxxxxxx|
             * +----------+----------+----------+
             * 0          ^ taken    ^ self.used
             *
             * After:
             * +----------+----------+----------+
             * | pending  |xxxxxxxxxxxxxxxxxxxxx|
             * +----------+----------+----------+
             * 0          ^ self.used
             */

            self.buf
                .copy_within(taken..self.used, 0);
            self.used -= taken;
        } else if taken >= self.used {
            self.used = 0;
        }
    }

    pub(crate) fn filled_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.used]
    }

    pub(crate) fn filled(&self) -> &[u8] {
        &self.buf[..self.used]
    }
}

#[cfg(feature = "std")]
impl DeframerVecBuffer {
    const INITIAL_READ_SIZE: usize = 4096;

    pub(crate) fn enable_read_buffer_reuse(&mut self) {
        self.reuse_read_buffer = true;
    }

    /// Read some bytes from `rd`, and add them to the buffer.
    pub(crate) fn read(&mut self, rd: &mut dyn io::Read, in_handshake: bool) -> io::Result<usize> {
        if let Err(err) = self.prepare_read(in_handshake) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, err));
        }

        // Try to do the largest reads possible. Note that if
        // we get a message with a length field out of range here,
        // we do a zero length read.  That looks like an EOF to
        // the next layer up, which is fine.
        match rd.read(&mut self.buf[self.used..]) {
            Ok(read) if read != 0 => {
                self.used += read;
                Ok(read)
            }
            result => {
                if self.reuse_read_buffer
                    && self.used == 0
                    && self.buf.len() > Self::INITIAL_READ_SIZE
                {
                    self.buf
                        .truncate(Self::INITIAL_READ_SIZE);
                    self.buf
                        .shrink_to(Self::INITIAL_READ_SIZE);
                }
                result
            }
        }
    }

    /// Resize the internal `buf` if necessary for reading more bytes.
    fn prepare_read(&mut self, is_joining_hs: bool) -> Result<(), &'static str> {
        /// TLS allows for handshake messages of up to 16MB.  We
        /// restrict that to 64KB to limit potential for denial-of-
        /// service.
        const MAX_HANDSHAKE_SIZE: u32 = 0xffff;

        let read_size = Self::INITIAL_READ_SIZE;

        // We allow a maximum of 64k of buffered data for handshake messages only. Enforce this
        // by varying the maximum allowed buffer size here based on whether a prefix of a
        // handshake payload is currently being buffered. Given that the first read of such a
        // payload will only ever be 4k bytes, the next time we come around here we allow a
        // larger buffer size. Once the large message and any following handshake messages in
        // the same flight have been consumed, `pop()` will call `discard()` to reset `used`.
        // At this point, the buffer resizing logic below should reduce the buffer size.
        let allow_max = match is_joining_hs {
            true => MAX_HANDSHAKE_SIZE as usize,
            false => MAX_WIRE_SIZE,
        };

        if self.used >= allow_max {
            return Err("message buffer full");
        }

        // If we can and need to increase the buffer size to allow a 4k read, do so. After
        // dealing with a large handshake message (exceeding `OutboundOpaqueMessage::MAX_WIRE_SIZE`),
        // make sure to reduce the buffer size again (large messages should be rare).
        // With reuse enabled, an empty buffer stays expanded until a socket read
        // stalls. This distinguishes consecutive large records from an idle peer.
        let mut need_capacity = Ord::min(allow_max, self.used + read_size);
        if !is_joining_hs && self.used >= read_size {
            // Finish a partial record in one read when the socket has enough
            // data. Keep the initial read and handshake limits unchanged.
            let body_len = usize::from(u16::from_be_bytes([self.buf[3], self.buf[4]]));
            let complete_record = 5 + body_len;
            if complete_record <= allow_max {
                need_capacity = Ord::max(need_capacity, complete_record);
            }
        }
        if need_capacity > self.buf.len() {
            self.buf.resize(need_capacity, 0);
        } else if (self.used == 0 && !self.reuse_read_buffer) || self.buf.len() > allow_max {
            self.buf.resize(need_capacity, 0);
            self.buf.shrink_to(need_capacity);
        }

        Ok(())
    }

    /// Append `bytes` to the end of this buffer.
    ///
    /// Return a `Range` saying where it went.
    pub(crate) fn extend(&mut self, bytes: &[u8]) -> Range<usize> {
        let len = bytes.len();
        let start = self.used;
        let end = start + len;
        if self.buf.len() < end {
            self.buf.resize(end, 0);
        }
        self.buf[start..end].copy_from_slice(bytes);
        self.used += len;
        Range { start, end }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn reuse_reads_consecutive_records_and_shrinks_when_idle() {
        struct WouldBlock;

        impl io::Read for WouldBlock {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }

        let mut buffer = DeframerVecBuffer::default();
        buffer.enable_read_buffer_reuse();
        let mut record = vec![0; 16_389];
        record[..5].copy_from_slice(&[23, 3, 3, 0x40, 0]);
        let mut input = record.as_slice();
        assert_eq!(buffer.read(&mut input, false).unwrap(), 4096);
        assert_eq!(buffer.read(&mut input, false).unwrap(), 12_293);
        buffer.discard(record.len());

        let mut input = record.as_slice();
        assert_eq!(buffer.read(&mut input, false).unwrap(), record.len());
        assert_eq!(buffer.filled(), record.as_slice());
        buffer.discard(record.len());

        assert_eq!(
            buffer
                .read(&mut &record[..1024], false)
                .unwrap(),
            1024
        );
        assert_eq!(
            buffer
                .read(&mut WouldBlock, false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(buffer.filled(), &record[..1024]);
        assert_eq!(
            buffer
                .read(&mut &record[1024..], false)
                .unwrap(),
            15_365
        );
        assert_eq!(buffer.filled(), record.as_slice());
        buffer.discard(record.len());

        assert_eq!(
            buffer
                .read(&mut WouldBlock, false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(buffer.buf.len(), 4096);
        assert_eq!(buffer.buf.capacity(), 4096);
    }

    #[test]
    fn large_partial_record_can_be_completed_in_one_read() {
        let mut buffer = DeframerVecBuffer::default();
        let mut record = vec![0; 16_389];
        record[..5].copy_from_slice(&[23, 3, 3, 0x40, 0]);
        let mut input = record.as_slice();
        assert_eq!(buffer.read(&mut input, false).unwrap(), 4096);
        assert_eq!(buffer.read(&mut input, false).unwrap(), 12_293);
        assert_eq!(buffer.filled(), record.as_slice());
        buffer.discard(record.len());
        assert_eq!(buffer.read(&mut input, false).unwrap(), 0);
        assert_eq!(buffer.buf.len(), 4096);
    }

    #[test]
    fn incomplete_or_invalid_record_keeps_bounded_read_size() {
        for (length, joins_handshake) in [(0xffffu16, false), (0x4000, true)] {
            let mut buffer = DeframerVecBuffer::default();
            let mut prefix = vec![0; 4096];
            let [high, low] = length.to_be_bytes();
            prefix[..5].copy_from_slice(&[22, 3, 3, high, low]);
            assert_eq!(
                buffer
                    .read(&mut prefix.as_slice(), joins_handshake)
                    .unwrap(),
                4096
            );
            buffer
                .prepare_read(joins_handshake)
                .unwrap();
            assert_eq!(buffer.buf.len(), 8192);
        }
    }
}

/// A borrowed version of [`DeframerVecBuffer`] that tracks discard operations
#[derive(Debug)]
pub(crate) struct DeframerSliceBuffer<'a> {
    // a fully initialized buffer that will be deframed
    buf: &'a mut [u8],
    // number of bytes to discard from the front of `buf` at a later time
    discard: usize,
}

impl<'a> DeframerSliceBuffer<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, discard: 0 }
    }

    /// Tracks a pending discard operation of `num_bytes`
    pub(crate) fn queue_discard(&mut self, num_bytes: usize) {
        self.discard += num_bytes;
    }

    pub(crate) fn pending_discard(&self) -> usize {
        self.discard
    }

    pub(crate) fn filled_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.discard..]
    }
}
