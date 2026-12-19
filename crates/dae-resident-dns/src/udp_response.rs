use dae_dns::DnsPacketView;

use crate::DNS_MAX_UDP_MESSAGE_SIZE;

const DNS_HEADER_LEN: usize = 12;
const DNS_CLASSIC_UDP_PAYLOAD_SIZE: usize = 512;
// Keep UDP DNS replies below the IPv6 minimum-MTU payload budget so transparent
// replies do not depend on IP fragmentation even when a client advertises 4096.
const DNS_SAFE_UDP_PAYLOAD_SIZE: usize = 1_232;
const DNS_TYPE_OPT: u16 = 41;
const DNS_FLAG_RESPONSE: u16 = 0x8000;
const DNS_FLAG_TRUNCATED: u16 = 0x0200;

pub fn fit_dns_response_to_udp_request(
    request: &[u8],
    response: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let view = DnsPacketView::parse(request)
        .map_err(|error| format!("parse DNS UDP request payload limit: {error}"))?;
    fit_udp_response(&view, response)
}

pub(crate) fn fit_udp_response(
    request: &DnsPacketView<'_>,
    response: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let payload_limit = request_udp_payload_limit(request)?;
    if response.len() <= payload_limit {
        return Ok(response);
    }
    build_truncated_udp_response(request, &response, payload_limit)
}

fn request_udp_payload_limit(view: &DnsPacketView<'_>) -> Result<usize, String> {
    let request = view.packet();
    let answer_count = read_u16(request, 6)? as usize;
    let authority_count = read_u16(request, 8)? as usize;
    let additional_count = read_u16(request, 10)? as usize;
    let mut offset = view.answer_offset();

    for _ in 0..answer_count.saturating_add(authority_count) {
        offset = skip_resource_record(request, offset)?.2;
    }

    let mut advertised = None;
    for _ in 0..additional_count {
        let (record_type, record_class, next) = skip_resource_record(request, offset)?;
        offset = next;
        if record_type != DNS_TYPE_OPT {
            continue;
        }
        if advertised.replace(record_class as usize).is_some() {
            return Err("DNS UDP request contains more than one OPT record".to_owned());
        }
    }
    if offset != request.len() {
        return Err("DNS UDP request has trailing bytes after its declared sections".to_owned());
    }

    Ok(advertised.unwrap_or(DNS_CLASSIC_UDP_PAYLOAD_SIZE).clamp(
        DNS_CLASSIC_UDP_PAYLOAD_SIZE,
        DNS_SAFE_UDP_PAYLOAD_SIZE.min(DNS_MAX_UDP_MESSAGE_SIZE),
    ))
}

fn build_truncated_udp_response(
    request_view: &DnsPacketView<'_>,
    response: &[u8],
    payload_limit: usize,
) -> Result<Vec<u8>, String> {
    if response.len() < DNS_HEADER_LEN {
        return Err("DNS UDP response is shorter than its header".to_owned());
    }
    let request = request_view.packet();
    let question_end = request_view.answer_offset();
    let preserve_question = question_end <= payload_limit;
    let mut truncated = Vec::with_capacity(if preserve_question {
        question_end
    } else {
        DNS_HEADER_LEN
    });
    truncated.extend_from_slice(&response[..DNS_HEADER_LEN]);
    truncated[..2].copy_from_slice(&request[..2]);
    let flags = read_u16(&truncated, 2)? | DNS_FLAG_RESPONSE | DNS_FLAG_TRUNCATED;
    truncated[2..4].copy_from_slice(&flags.to_be_bytes());
    if preserve_question {
        truncated[4..6].copy_from_slice(&request[4..6]);
        truncated.extend_from_slice(&request[DNS_HEADER_LEN..question_end]);
    } else {
        truncated[4..6].copy_from_slice(&0_u16.to_be_bytes());
    }
    truncated[6..12].fill(0);
    Ok(truncated)
}

fn skip_resource_record(packet: &[u8], offset: usize) -> Result<(u16, u16, usize), String> {
    let fixed = skip_wire_name(packet, offset)?;
    if fixed.saturating_add(10) > packet.len() {
        return Err("DNS resource record header is truncated".to_owned());
    }
    let record_type = read_u16(packet, fixed)?;
    let record_class = read_u16(packet, fixed + 2)?;
    let data_len = read_u16(packet, fixed + 8)? as usize;
    let next = fixed
        .checked_add(10)
        .and_then(|offset| offset.checked_add(data_len))
        .ok_or_else(|| "DNS resource record length overflow".to_owned())?;
    if next > packet.len() {
        return Err("DNS resource record payload is truncated".to_owned());
    }
    Ok((record_type, record_class, next))
}

fn skip_wire_name(packet: &[u8], offset: usize) -> Result<usize, String> {
    dae_dns::scan_dns_name(packet, offset, packet.len(), true)
        .map_err(|error| format!("invalid DNS resource record name: {error}"))
}

fn read_u16(packet: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = packet
        .get(offset..offset + 2)
        .ok_or_else(|| "DNS packet field is truncated".to_owned())?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}
