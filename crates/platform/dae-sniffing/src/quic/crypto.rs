use std::borrow::Cow;

use crate::SniffingError;
use crate::packet::PACKET_SNIFFER_MAX_BUFFERED_BYTES;

const PAGE_BYTES: usize = 1024;
const WORD_BYTES: usize = u64::BITS as usize;

struct CryptoPage {
    bytes: [u8; PAGE_BYTES],
    received: [u64; PAGE_BYTES / WORD_BYTES],
}

impl CryptoPage {
    fn new() -> Self {
        Self {
            bytes: [0; PAGE_BYTES],
            received: [0; PAGE_BYTES / WORD_BYTES],
        }
    }

    fn insert(&mut self, mut offset: usize, mut data: &[u8]) -> Result<(), SniffingError> {
        while !data.is_empty() {
            let word = &mut self.received[offset / WORD_BYTES];
            let shift = offset % WORD_BYTES;
            let len = data.len().min(WORD_BYTES - shift);
            let mask = (u64::MAX >> (WORD_BYTES - len)) << shift;
            let bytes = &mut self.bytes[offset..offset + len];
            if *word & mask != 0 {
                for (index, (&old, &new)) in bytes.iter().zip(data).enumerate() {
                    if *word & (1 << (shift + index)) != 0 && old != new {
                        return Err(SniffingError::ConflictingQuicCrypto);
                    }
                }
            }
            bytes.copy_from_slice(&data[..len]);
            *word |= mask;
            offset += len;
            data = &data[len..];
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct CryptoReassembly {
    pages: Vec<Option<Box<CryptoPage>>>,
    contiguous: usize,
}

impl CryptoReassembly {
    pub(super) fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    pub(super) fn insert(&mut self, offset: u64, mut data: &[u8]) -> Result<(), SniffingError> {
        if data.is_empty() {
            return Ok(());
        }
        let mut offset = usize::try_from(offset).map_err(|_| SniffingError::DataTooLarge)?;
        let end = offset
            .checked_add(data.len())
            .filter(|&end| end <= PACKET_SNIFFER_MAX_BUFFERED_BYTES)
            .ok_or(SniffingError::DataTooLarge)?;
        let page_count = end.div_ceil(PAGE_BYTES);
        if self.pages.len() < page_count {
            self.pages.resize_with(page_count, || None);
        }
        while !data.is_empty() {
            let index = offset / PAGE_BYTES;
            let position = offset % PAGE_BYTES;
            let len = data.len().min(PAGE_BYTES - position);
            let page = self.pages[index].get_or_insert_with(|| Box::new(CryptoPage::new()));
            page.insert(position, &data[..len])?;
            offset += len;
            data = &data[len..];
        }
        Ok(())
    }

    pub(super) fn client_hello(&mut self) -> Result<Cow<'_, [u8]>, SniffingError> {
        while let Some(Some(page)) = self.pages.get(self.contiguous / PAGE_BYTES) {
            let offset = self.contiguous % PAGE_BYTES;
            let shift = offset % WORD_BYTES;
            let received = (page.received[offset / WORD_BYTES] >> shift).trailing_ones() as usize;
            self.contiguous += received;
            if received < WORD_BYTES - shift {
                break;
            }
        }
        if self.contiguous < 4 {
            return Err(SniffingError::NeedMore);
        }
        let first = &self.pages[0]
            .as_ref()
            .expect("contiguous CRYPTO prefix")
            .bytes;
        if first[0] != 1 {
            return Err(SniffingError::NotApplicable);
        }
        let len = 4 + u32::from_be_bytes([0, first[1], first[2], first[3]]) as usize;
        if len > PACKET_SNIFFER_MAX_BUFFERED_BYTES {
            return Err(SniffingError::DataTooLarge);
        }
        if self.contiguous < len {
            return Err(SniffingError::NeedMore);
        }
        if len <= PAGE_BYTES {
            return Ok(Cow::Borrowed(&first[..len]));
        }
        let mut hello = Vec::with_capacity(len);
        for page in self.pages.iter().take(len.div_ceil(PAGE_BYTES)) {
            let bytes = &page.as_ref().expect("contiguous ClientHello").bytes;
            hello.extend_from_slice(&bytes[..(len - hello.len()).min(PAGE_BYTES)]);
        }
        Ok(Cow::Owned(hello))
    }
}
