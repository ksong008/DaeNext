use super::*;
#[cfg(any(test, feature = "test-support"))]
use dae_outbound_core::vless::contract::is_xtls_rprx_vision_flow;
#[cfg(any(test, feature = "test-support"))]
use dae_resident_transport::VisionUnpadState;

mod actor;
#[cfg(test)]
pub(in crate::udp) use actor::test_reply_handle;
pub use actor::{UdpReplyDispatcher, UdpReplyHandle};

pub fn parse_xudp_response_frame(input: &[u8]) -> Result<Option<(Vec<u8>, usize)>, String> {
    if input.len() < 2 {
        return Ok(None);
    }
    let metadata_len = u16::from_be_bytes([input[0], input[1]]) as usize;
    let payload_len_offset = 2 + metadata_len;
    if input.len() < payload_len_offset + 2 {
        return Ok(None);
    }
    let payload_len =
        u16::from_be_bytes([input[payload_len_offset], input[payload_len_offset + 1]]) as usize;
    let payload_offset = payload_len_offset + 2;
    if input.len() < payload_offset + payload_len {
        return Ok(None);
    }
    Ok(Some((
        input[payload_offset..payload_offset + payload_len].to_vec(),
        payload_offset + payload_len,
    )))
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../../tests/support/udp/reply/helpers.rs"]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
pub use self::test_support::{parse_vless_udp_response, parse_xudp_response_payload};
