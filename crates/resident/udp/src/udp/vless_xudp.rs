use super::*;

pub fn xudp_new_frame(original_dst: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    append_xudp_frame(&mut out, Some(original_dst), payload, None)?;
    Ok(out)
}

pub fn xudp_keep_frame(payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    append_xudp_frame(&mut out, None, payload, None)?;
    Ok(out)
}

/// Destination metadata appears only on the first datagram of a carrier.
/// A Vision block has its own 16-bit length, independent of the XUDP length.
pub(super) fn append_xudp_frame(
    out: &mut Vec<u8>,
    destination: Option<SocketAddr>,
    payload: &[u8],
    vision_key: Option<[u8; 16]>,
) -> Result<(), String> {
    let payload_len = u16::try_from(payload.len())
        .map_err(|_| format!("XUDP payload too large: {} bytes", payload.len()))?;
    let [hi, lo] = payload_len.to_be_bytes();
    // Compose the short wire prefix on the stack. The KEEP path needs
    // exactly two appends, irrespective of the caller's current length.
    let mut opening = [0u8; 28];
    let keep = [0, 4, 0, 0, XUDP_COMMAND_KEEP, XUDP_OPTION_DATA, hi, lo];
    let prefix: &[u8] = if let Some(peer) = destination {
        let addr_end = match peer {
            SocketAddr::V4(addr) => {
                opening[9] = 1;
                opening[10..14].copy_from_slice(&addr.ip().octets());
                14
            }
            SocketAddr::V6(addr) => {
                opening[9] = 3;
                opening[10..26].copy_from_slice(&addr.ip().octets());
                26
            }
        };
        opening[1] = (addr_end - 2) as u8;
        opening[4..7].copy_from_slice(&[XUDP_COMMAND_NEW, XUDP_OPTION_DATA, XUDP_NETWORK_UDP]);
        opening[7..9].copy_from_slice(&peer.port().to_be_bytes());
        opening[addr_end..addr_end + 2].copy_from_slice(&[hi, lo]);
        &opening[..addr_end + 2]
    } else {
        &keep
    };
    let total = prefix.len() + payload.len();
    let append = |dst: &mut Vec<u8>, data: &[u8]| {
        dst.extend_from_slice(prefix);
        dst.extend_from_slice(data);
    };

    if let Some(key) = vision_key {
        let mut uuid_sent = destination.is_none();
        let tail_len = total.saturating_sub(usize::from(u16::MAX));
        let (first, rest) = payload.split_at(payload.len() - tail_len);
        append_vision_block(
            out,
            (total - tail_len) as u16,
            VISION_COMMAND_CONTINUE,
            key,
            &mut uuid_sent,
            false,
            |out| append(out, first),
        );
        if !rest.is_empty() {
            append_vision_block(
                out,
                rest.len() as u16,
                VISION_COMMAND_CONTINUE,
                key,
                &mut uuid_sent,
                false,
                |out| out.extend_from_slice(rest),
            );
        }
    } else {
        out.reserve(total);
        append(out, payload);
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../../tests/support/udp/vless_xudp/helpers.rs"]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
pub use self::test_support::build_vless_udp_request;
