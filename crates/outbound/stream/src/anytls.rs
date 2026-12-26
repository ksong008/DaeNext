pub mod padding;

pub use dialer::anytls::AnyTLSLink;
pub use dialer::anytls::{contract, link};
pub use padding::AnyTlsPaddingScheme;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnyTlsFrame {
    pub cmd: u8,
    pub sid: u32,
    pub data: Vec<u8>,
}

impl AnyTlsFrame {
    pub fn data_len(&self) -> usize {
        self.data.len()
    }
}
