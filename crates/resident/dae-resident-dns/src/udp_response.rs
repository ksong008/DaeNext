use crate::edns::{self, Edns};
use dae_dns::{DNS_FLAG_RESPONSE, DNS_FLAG_TRUNCATED, DNS_HEADER_LEN, DnsPacketView};

pub fn fit_dns_response_to_udp_request(
    request: &[u8],
    response: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let view = DnsPacketView::parse(request)
        .map_err(|err| format!("parse DNS UDP request payload limit: {err}"))?;
    fit_udp_response(&view, response)
}

pub(crate) fn fit_udp_response(
    request: &DnsPacketView<'_>,
    response: Vec<u8>,
) -> Result<Vec<u8>, String> {
    fit_with_edns(request, edns::inspect(request)?, response)
}

pub(crate) fn fit_with_edns(
    request: &DnsPacketView<'_>,
    opt: Option<Edns>,
    response: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let limit = Edns::limit(opt);
    if response.len() <= limit {
        return Ok(response);
    }
    truncated(request, opt, &response)
}

pub(crate) fn truncated(
    request: &DnsPacketView<'_>,
    opt: Option<Edns>,
    response: &[u8],
) -> Result<Vec<u8>, String> {
    let limit = Edns::limit(opt);
    // RFC 9619 single question, including the longest legal DNS name and an
    // empty OPT, fits in 12 + 255 + 4 + 11 = 282 bytes.
    if request.question_count() > 1
        || request.answer_offset() + if opt.is_some() { 11 } else { 0 } > limit
    {
        return Err("invalid DNS question for truncated reply".into());
    }
    let mut out = Vec::with_capacity(request.answer_offset() + 11);
    out.extend_from_slice(&request.packet()[..request.answer_offset()]);
    let flags =
        u16::from_be_bytes([response[2], response[3]]) | DNS_FLAG_RESPONSE | DNS_FLAG_TRUNCATED;
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    out[2] = (out[2] & !1) | (request.packet()[2] & 1);
    out[3] = (out[3] & !16) | (request.packet()[3] & 16);
    out[6..DNS_HEADER_LEN].fill(0);
    if let Some(offer) = opt {
        offer.append(
            &mut out,
            edns::extended_rcode(response).ok_or("invalid EDNS response")?,
        );
    }
    Ok(out)
}
