use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Base64DecodeError {
    pub returned: String,
    pub message: String,
}

impl fmt::Display for Base64DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Base64DecodeError {}

pub fn base64_url_decode(input: &str) -> Result<Vec<u8>, Base64DecodeError> {
    decode_with(input, &URL_SAFE)
}

pub fn base64_std_decode(input: &str) -> Result<Vec<u8>, Base64DecodeError> {
    decode_with(input, &STANDARD)
}

fn decode_with(
    input: &str,
    engine: &base64::engine::GeneralPurpose,
) -> Result<Vec<u8>, Base64DecodeError> {
    let trimmed = input.trim();
    let mut padded = trimmed.to_owned();
    let remainder = padded.len() % 4;
    if remainder > 0 {
        padded.extend(std::iter::repeat_n('=', 4 - remainder));
    }

    engine
        .decode(padded.as_bytes())
        .map_err(|source| Base64DecodeError {
            returned: trimmed.to_owned(),
            message: base64_decode_error_message(source),
        })
}

fn base64_decode_error_message(source: base64::DecodeError) -> String {
    match source {
        base64::DecodeError::InvalidByte(offset, _) => {
            format!("illegal base64 data at input byte {offset}")
        }
        base64::DecodeError::InvalidLength(offset) => {
            format!("illegal base64 data at input byte {offset}")
        }
        base64::DecodeError::InvalidLastSymbol(offset, _) => {
            format!("illegal base64 data at input byte {offset}")
        }
        base64::DecodeError::InvalidPadding => "illegal base64 data at input byte 0".to_owned(),
    }
}

#[cfg(test)]
#[path = "../tests/unit/base64_decode/tests.rs"]
mod tests;
