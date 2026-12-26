use crate::{DnsError, DnsPacketView, validate_dns_packet_response_for_request_fast};

/// Semantics that must agree before a DNS wire response can be reused.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct DnsRequestReuse {
    flags: u16,
    edns: Option<(u16, u8, u16)>,
}

impl Default for DnsRequestReuse {
    fn default() -> Self {
        Self {
            flags: 0x0100,
            edns: None,
        }
    }
}

impl DnsRequestReuse {
    /// Read an already resolved answer for a local, cache-only RD=0 request.
    /// CD, AD, DO, version and all other reuse constraints remain unchanged.
    pub fn recursive_answer(mut self) -> Self {
        self.flags |= 0x0100;
        self
    }

    /// Unknown options and request layouts are forwarded without reuse.
    pub fn from_request(request: &DnsPacketView<'_>) -> Option<Self> {
        let packet = request.packet();
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        if request.question_count() != 1 || flags & !0x0130 != 0 || packet[6..10] != [0; 4] {
            return None;
        }
        let additional = u16::from_be_bytes([packet[10], packet[11]]);
        let offset = request.answer_offset();
        let edns = match additional {
            0 if offset == packet.len() => None,
            1 if packet.len() == offset + 11 => {
                let rr = &packet[offset..];
                // Root owner, OPT, no extended request rcode, reserved flags or options.
                if rr[..3] != [0, 0, 41] || rr[5] != 0 || rr[9..11] != [0, 0] {
                    return None;
                }
                let edns_flags = u16::from_be_bytes([rr[7], rr[8]]);
                if edns_flags & !0x8000 != 0 {
                    return None;
                }
                Some((u16::from_be_bytes([rr[3], rr[4]]), rr[6], edns_flags))
            }
            _ => return None,
        };
        Some(Self { flags, edns })
    }
}

/// Restore request-specific bytes without changing offsets used by compression.
pub fn restore_dns_response_for_request(
    request: &DnsPacketView<'_>,
    response: &mut [u8],
) -> Result<(), DnsError> {
    let view = DnsPacketView::parse(response)?;
    validate_dns_packet_response_for_request_fast(request, Some(&view), false)
        .map_err(|_| DnsError::InvalidDnsName)?;
    if request.answer_offset() != view.answer_offset() {
        return Err(DnsError::InvalidDnsName);
    }
    let end = request.answer_offset();
    response[12..end].copy_from_slice(&request.packet()[12..end]);
    response[..2].copy_from_slice(&request.id().to_be_bytes());
    let flags = (u16::from_be_bytes([response[2], response[3]]) & !0x0110)
        | (u16::from_be_bytes([request.packet()[2], request.packet()[3]]) & 0x0110);
    response[2..4].copy_from_slice(&flags.to_be_bytes());
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/reuse.rs"]
mod tests;
