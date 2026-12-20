use std::fmt;
use std::str;

pub const MAGIC_NETWORK_TYPE: u8 = 0;
const MAGIC_NETWORK_FRAME_OVERHEAD: usize = 2 + 4 + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MagicNetworkEncoding {
    PlainWhenEligible,
    Framed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MagicNetwork {
    pub network: Vec<u8>,
    pub mark: u32,
    pub mptcp: bool,
}

impl MagicNetwork {
    pub fn network_str(&self) -> Result<&str, str::Utf8Error> {
        str::from_utf8(&self.network)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MagicNetworkError {
    UnknownEncoding,
    NetworkTooLong { len: usize },
    MarkTooBig,
    OutputTooSmall { needed: usize, available: usize },
}

impl fmt::Display for MagicNetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEncoding => f.write_str("unknown magic network encoding"),
            Self::NetworkTooLong { len } => write!(f, "network too long: {len}"),
            Self::MarkTooBig => f.write_str("mark is too big"),
            Self::OutputTooSmall { needed, available } => {
                write!(f, "output too small: need {needed} bytes, have {available}")
            }
        }
    }
}

impl std::error::Error for MagicNetworkError {}

pub fn encode_magic_network(
    network: impl AsRef<[u8]>,
    mark: u32,
    mptcp: bool,
) -> Result<Vec<u8>, MagicNetworkError> {
    encode_magic_network_with_encoding(
        network,
        mark,
        mptcp,
        MagicNetworkEncoding::PlainWhenEligible,
    )
}

pub fn encode_magic_network_with_encoding(
    network: impl AsRef<[u8]>,
    mark: u32,
    mptcp: bool,
    encoding: MagicNetworkEncoding,
) -> Result<Vec<u8>, MagicNetworkError> {
    let network_bytes = network.as_ref();
    let encoded_len = magic_network_encoded_len(network_bytes, mark, mptcp, encoding)?;
    let mut encoded = Vec::with_capacity(encoded_len);
    write_magic_network_to_vec(network_bytes, mark, mptcp, encoding, &mut encoded)?;
    Ok(encoded)
}

pub fn magic_network_encoded_len(
    network: impl AsRef<[u8]>,
    mark: u32,
    mptcp: bool,
    encoding: MagicNetworkEncoding,
) -> Result<usize, MagicNetworkError> {
    let network_bytes = network.as_ref();
    if uses_plaintext_encoding(network_bytes, mark, mptcp, encoding) {
        return Ok(network_bytes.len());
    }

    if network_bytes.len() > u8::MAX as usize {
        return Err(MagicNetworkError::NetworkTooLong {
            len: network_bytes.len(),
        });
    }
    Ok(MAGIC_NETWORK_FRAME_OVERHEAD + network_bytes.len())
}

pub fn write_magic_network_to_vec(
    network: impl AsRef<[u8]>,
    mark: u32,
    mptcp: bool,
    encoding: MagicNetworkEncoding,
    output: &mut Vec<u8>,
) -> Result<usize, MagicNetworkError> {
    let network_bytes = network.as_ref();
    let encoded_len = magic_network_encoded_len(network_bytes, mark, mptcp, encoding)?;
    output.reserve(encoded_len);
    if uses_plaintext_encoding(network_bytes, mark, mptcp, encoding) {
        output.extend_from_slice(network_bytes);
    } else {
        output.push(MAGIC_NETWORK_TYPE);
        output.push(network_bytes.len() as u8);
        output.extend_from_slice(network_bytes);
        output.extend_from_slice(&mark.to_be_bytes());
        output.push(u8::from(mptcp));
    }
    Ok(encoded_len)
}

pub fn write_magic_network_to_slice(
    network: impl AsRef<[u8]>,
    mark: u32,
    mptcp: bool,
    encoding: MagicNetworkEncoding,
    output: &mut [u8],
) -> Result<usize, MagicNetworkError> {
    let network_bytes = network.as_ref();
    let encoded_len = magic_network_encoded_len(network_bytes, mark, mptcp, encoding)?;
    if output.len() < encoded_len {
        return Err(MagicNetworkError::OutputTooSmall {
            needed: encoded_len,
            available: output.len(),
        });
    }
    if uses_plaintext_encoding(network_bytes, mark, mptcp, encoding) {
        output[..encoded_len].copy_from_slice(network_bytes);
    } else {
        output[0] = MAGIC_NETWORK_TYPE;
        output[1] = network_bytes.len() as u8;
        output[2..2 + network_bytes.len()].copy_from_slice(network_bytes);
        let mark_offset = 2 + network_bytes.len();
        output[mark_offset..mark_offset + 4].copy_from_slice(&mark.to_be_bytes());
        output[mark_offset + 4] = u8::from(mptcp);
    }
    Ok(encoded_len)
}

pub fn parse_magic_network(input: &[u8]) -> Result<MagicNetwork, MagicNetworkError> {
    if input.is_empty() {
        return Ok(MagicNetwork {
            network: Vec::new(),
            mark: 0,
            mptcp: false,
        });
    }

    if is_plaintext_eligible(input) {
        return Ok(MagicNetwork {
            network: input.to_vec(),
            mark: 0,
            mptcp: false,
        });
    }

    if input.len() < 2 || input[0] != MAGIC_NETWORK_TYPE {
        return Err(MagicNetworkError::UnknownEncoding);
    }

    let network_len = input[1] as usize;
    let min_len = 2 + network_len + 4 + 1;
    if input.len() < min_len {
        return Err(MagicNetworkError::UnknownEncoding);
    }

    let network_start = 2;
    let network_end = network_start + network_len;
    let mark_start = network_end;
    let mark_end = mark_start + 4;
    let network = input[network_start..network_end].to_vec();
    let mark = u32::from_be_bytes([
        input[mark_start],
        input[mark_start + 1],
        input[mark_start + 2],
        input[mark_start + 3],
    ]);

    if mark_exceeds_i32_compat(mark) {
        return Err(MagicNetworkError::MarkTooBig);
    }

    Ok(MagicNetwork {
        network,
        mark,
        mptcp: input[mark_end] == 1,
    })
}

/// Decide whether a network is carried in the plaintext (unencoded) form.
///
/// Both `encode_magic_network` and `parse_magic_network` use this same
/// predicate so the plaintext/encoded decision is symmetric and round-trips
/// are exact: a network is plaintext only when its first UTF-8 char is
/// printable AND it contains no control byte anywhere. A network whose first
/// char is not printable (e.g. `b"\x01tcp"`) must not be emitted as plaintext
/// because the parser would not classify it as plaintext either and would fail
/// to decode it; it always takes the encoded form (which starts with the
/// control byte MAGIC_NETWORK_TYPE, forcing the parser into the encoded path).
/// Requiring "no control bytes anywhere" additionally guarantees the plaintext
/// form can never be confused with the encoded layout. Control bytes are
/// ASCII controls (0x00-0x1F), DEL (0x7F) and C1 controls (0x80-0x9F);
/// printable multi-byte UTF-8 and non-UTF-8 payloads without control bytes
/// (e.g. `b"tcp\xff"`) keep the historical plaintext behavior.
fn is_plaintext_eligible(network: &[u8]) -> bool {
    if !starts_with_printable_rune(network) {
        return false;
    }
    !network
        .iter()
        .any(|byte| *byte < 0x20 || (0x7F..=0x9F).contains(byte))
}

fn uses_plaintext_encoding(
    network: &[u8],
    mark: u32,
    mptcp: bool,
    encoding: MagicNetworkEncoding,
) -> bool {
    encoding == MagicNetworkEncoding::PlainWhenEligible
        && mark == 0
        && !mptcp
        && is_plaintext_eligible(network)
}

fn starts_with_printable_rune(input: &[u8]) -> bool {
    let Some(ch) = first_utf8_char(input) else {
        return false;
    };

    !ch.is_control()
}

fn first_utf8_char(input: &[u8]) -> Option<char> {
    for len in 1..=4 {
        if input.len() < len {
            return None;
        }
        let Ok(text) = str::from_utf8(&input[..len]) else {
            continue;
        };
        let mut chars = text.chars();
        let ch = chars.next()?;
        if ch.len_utf8() == len {
            return Some(ch);
        }
    }
    None
}

#[cfg(target_pointer_width = "32")]
fn mark_exceeds_i32_compat(mark: u32) -> bool {
    u32::BITS - mark.leading_zeros() >= usize::BITS
}

#[cfg(not(target_pointer_width = "32"))]
fn mark_exceeds_i32_compat(_mark: u32) -> bool {
    false
}

#[cfg(test)]
#[path = "../tests/unit/magic_network/tests.rs"]
mod tests;
