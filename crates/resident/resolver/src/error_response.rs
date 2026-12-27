use crate::edns::{self, Edns};
use dns::{
    DNS_FLAG_RECURSION_AVAILABLE, DNS_FLAG_RECURSION_DESIRED, DNS_FLAG_RESPONSE, DNS_HEADER_LEN,
    DNS_RCODE_MASK, DNS_RCODE_NOERROR, DNS_RCODE_SERVFAIL, DnsPacketView,
};

const OPCODE: u16 = 0x7800;
const FORMERR: u16 = 1;
const NOTIMP: u16 = 4;
const BADVERS: u16 = 16;

pub fn build_reject_response(request: &[u8], view: &DnsPacketView<'_>) -> Result<Vec<u8>, String> {
    if request.len() < view.answer_offset() {
        return Err("DNS request question section is truncated".into());
    }
    Ok(empty_reply(
        request,
        Some(view),
        DNS_RCODE_NOERROR,
        edns::inspect(view)?,
    ))
}

pub fn build_dns_server_failure_response(request: &[u8]) -> Result<Vec<u8>, String> {
    match check_query(request)? {
        CheckedQuery::Query(view, opt) => {
            Ok(empty_reply(request, Some(&view), DNS_RCODE_SERVFAIL, opt))
        }
        CheckedQuery::Reply(reply) => Ok(reply),
    }
}

// Header-only errors must not copy an unvalidated or multi-question section.
fn empty_reply(
    request: &[u8],
    view: Option<&DnsPacketView<'_>>,
    rcode: u16,
    opt: Option<Edns>,
) -> Vec<u8> {
    let end = view.map_or(DNS_HEADER_LEN, DnsPacketView::answer_offset);
    let mut reply = Vec::with_capacity(end + 11);
    reply.extend_from_slice(&request[..end]);
    let flags = u16::from_be_bytes([request[2], request[3]]);
    let flags = DNS_FLAG_RESPONSE
        | DNS_FLAG_RECURSION_AVAILABLE
        | (flags & (OPCODE | DNS_FLAG_RECURSION_DESIRED))
        | (rcode & DNS_RCODE_MASK);
    reply[2..4].copy_from_slice(&flags.to_be_bytes());
    let clear_from = if view.is_some() { 6 } else { 4 };
    reply[clear_from..DNS_HEADER_LEN].fill(0);
    if let Some(offer) = opt {
        offer.append(&mut reply, (rcode >> 4) as u8);
    }
    reply
}

pub(crate) enum CheckedQuery<'a> {
    Query(DnsPacketView<'a>, Option<Edns>),
    Reply(Vec<u8>),
}

/// Only endpoints which terminate DNS negotiate EDNS. An as-is forwarder
/// must leave the OPT record untouched in both directions.
pub(crate) fn check_query(payload: &[u8]) -> Result<CheckedQuery<'_>, String> {
    if payload.len() < DNS_HEADER_LEN || payload[2] & 0x80 != 0 {
        return Err("expected a DNS query header".into());
    }
    if let Some(reply) = header_reply(payload) {
        return Ok(CheckedQuery::Reply(reply));
    }
    let Ok(view) = DnsPacketView::parse(payload) else {
        return Ok(CheckedQuery::Reply(empty_reply(
            payload, None, FORMERR, None,
        )));
    };
    Ok(check_sections(view))
}

pub(crate) fn header_reply(payload: &[u8]) -> Option<Vec<u8>> {
    let code = if payload[2] & 0x78 != 0 {
        NOTIMP
    } else if u16::from_be_bytes([payload[4], payload[5]]) > 1 {
        FORMERR
    } else {
        return None;
    };
    // As in check_sections, reply with a fresh OPT if the offer can be
    // identified. Never echo options or an unvalidated question section.
    let opt = DnsPacketView::parse(payload)
        .ok()
        .and_then(|view| edns::offer(&view).unwrap_or_else(|seen| seen));
    Some(empty_reply(payload, None, code, opt))
}

pub(crate) fn check_sections(view: DnsPacketView<'_>) -> CheckedQuery<'_> {
    let payload = view.packet();
    let opt = match edns::offer(&view) {
        Ok(opt) => opt,
        Err(seen) => {
            return CheckedQuery::Reply(empty_reply(payload, Some(&view), FORMERR, seen));
        }
    };
    let code = if opt.is_some_and(|o| o.version != 0) {
        BADVERS
    } else if view.question_count() == 0 {
        NOTIMP
    } else {
        return CheckedQuery::Query(view, opt);
    };
    CheckedQuery::Reply(empty_reply(payload, Some(&view), code, opt))
}

#[cfg(test)]
#[path = "../tests/unit/error_response.rs"]
mod tests;
