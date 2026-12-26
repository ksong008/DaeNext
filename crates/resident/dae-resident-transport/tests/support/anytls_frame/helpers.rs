use super::*;

impl AnyTlsFrameReader {
    pub fn buffered_len(&self) -> usize {
        #[cfg(not(feature = "test-anytls-legacy-frame-reader"))]
        {
            self.buffered.len()
        }
        #[cfg(feature = "test-anytls-legacy-frame-reader")]
        {
            0
        }
    }
}
