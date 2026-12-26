use super::*;

impl AesCtr {
    /// Xray's camouflage CTR uses the fixed BLAKE3 derive-key context
    /// `VLESS`, with the caller-provided material as the derive input.
    /// Keeping this separate from the AEAD context is important: the relay
    /// public-key XOR and the `random` record-header camouflage are not
    /// derived from their wire context bytes.
    pub(super) fn new(key_material: &[u8], iv: &[u8; 16]) -> Self {
        let mut key = derive_key_bytes(b"VLESS", key_material);
        let state = Self {
            cipher: Aes256::new_from_slice(&key).expect("VLESS CTR key length"),
            counter: *iv,
            block: [0; 16],
            offset: 16,
        };
        cleanse_secret(&mut key);
        state
    }

    pub(super) fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            if self.offset == 16 {
                self.block = self.counter;
                self.cipher.encrypt_block((&mut self.block).into());
                self.offset = 0;
                for index in (0..16).rev() {
                    self.counter[index] = self.counter[index].wrapping_add(1);
                    if self.counter[index] != 0 {
                        break;
                    }
                }
            }
            *byte ^= self.block[self.offset];
            self.offset += 1;
        }
    }
}

impl Drop for AesCtr {
    fn drop(&mut self) {
        cleanse_secret(&mut self.counter);
        cleanse_secret(&mut self.block);
        self.offset = 0;
    }
}

impl VisionRecordHeaderMask {
    pub(super) fn apply(&mut self, ctr: &mut AesCtr, mut bytes: &mut [u8], decode: bool) {
        while !bytes.is_empty() {
            let skip = self.body_remaining.min(bytes.len());
            self.body_remaining -= skip;
            bytes = &mut bytes[skip..];
            if bytes.is_empty() {
                break;
            }

            let count = (RECORD_HEADER_LEN - self.filled).min(bytes.len());
            let (header_bytes, rest) = bytes.split_at_mut(count);
            let header = &mut self.header[self.filled..self.filled + count];
            if decode {
                ctr.apply(header_bytes);
            }
            header.copy_from_slice(header_bytes);
            if !decode {
                ctr.apply(header_bytes);
            }
            self.filled += count;
            if self.filled == RECORD_HEADER_LEN {
                if self.header[..3] == [23, 3, 3] {
                    self.body_remaining =
                        u16::from_be_bytes([self.header[3], self.header[4]]).into();
                }
                self.filled = 0;
            }
            bytes = rest;
        }
    }
}
