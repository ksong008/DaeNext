use dae_dns::{
    DNS_FLAG_RECURSION_AVAILABLE, DNS_FLAG_RECURSION_DESIRED, DNS_FLAG_RESPONSE,
    DNS_FLAG_TRUNCATED, DNS_HEADER_LEN, DNS_RCODE_MASK, DNS_RCODE_NOERROR, DNS_RCODE_SERVFAIL,
    DnsPacketView,
};

pub fn build_reject_response(request: &[u8], view: &DnsPacketView<'_>) -> Result<Vec<u8>, String> {
    build_empty_dns_response(request, view, DNS_RCODE_NOERROR, false)
}

pub fn build_dns_server_failure_response(request: &[u8]) -> Result<Vec<u8>, String> {
    let view = DnsPacketView::parse(request)
        .map_err(|err| format!("parse DNS request for SERVFAIL: {err}"))?;
    ensure_dns_request(&view)?;
    build_empty_dns_response(request, &view, DNS_RCODE_SERVFAIL, false)
}

#[cfg(test)]
fn build_dns_truncated_response(request: &[u8]) -> Result<Vec<u8>, String> {
    let view =
        DnsPacketView::parse(request).map_err(|err| format!("parse DNS request for TC: {err}"))?;
    ensure_dns_request(&view)?;
    build_empty_dns_response(request, &view, DNS_RCODE_NOERROR, true)
}

fn ensure_dns_request(view: &DnsPacketView<'_>) -> Result<(), String> {
    if view.response() {
        return Err("DNS request expected but DNS response received".to_owned());
    }
    if view.question_count() == 0 {
        return Err("DNS request has no question".to_owned());
    }
    Ok(())
}

fn build_empty_dns_response(
    request: &[u8],
    view: &DnsPacketView<'_>,
    rcode: u16,
    truncated: bool,
) -> Result<Vec<u8>, String> {
    if request.len() < view.answer_offset() {
        return Err("DNS request question section is truncated".to_owned());
    }
    if request.len() < DNS_HEADER_LEN {
        return Err("DNS request header is truncated".to_owned());
    }
    let request_flags = u16::from_be_bytes([request[2], request[3]]);
    let mut response_flags = DNS_FLAG_RESPONSE
        | DNS_FLAG_RECURSION_AVAILABLE
        | (request_flags & DNS_FLAG_RECURSION_DESIRED)
        | (rcode & DNS_RCODE_MASK);
    if truncated {
        response_flags |= DNS_FLAG_TRUNCATED;
    }

    let mut response = Vec::with_capacity(view.answer_offset());
    response.extend_from_slice(&request[0..2]);
    response.extend_from_slice(&response_flags.to_be_bytes());
    response.extend_from_slice(&(view.question_count() as u16).to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&request[DNS_HEADER_LEN..view.answer_offset()]);
    Ok(response)
}

#[cfg(test)]
#[path = "../tests/unit/error_response/tests.rs"]
mod tests;
