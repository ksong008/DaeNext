use std::net::Ipv4Addr;

use crate::cache::DNS_CACHE_MAX_ENTRIES;
use crate::cache_key::DnsCacheKey;
use crate::error::DnsError;
use crate::message::{DnsPacketQuestionView, DnsQuestion};
use crate::{
    DNS_DEFAULT_PORT, DNS_FLAG_RECURSION_AVAILABLE, DNS_FLAG_RECURSION_DESIRED, DNS_FLAG_RESPONSE,
    DNS_RCODE_NOERROR,
};

pub const ACTIVE_DNS_DEFAULT_TARGET_PORT: u16 = DNS_DEFAULT_PORT;
pub const ACTIVE_DNS_DEFAULT_UPSTREAM_IP: &str = "127.0.0.1";
pub const ACTIVE_DNS_DEFAULT_UPSTREAM_PORT: u16 = 10530;
pub const ACTIVE_DNS_DEFAULT_QNAME: &str = "connectivity-check.invalid.";
pub const ACTIVE_DNS_QTYPE_A: u16 = 1;
pub const ACTIVE_DNS_QCLASS_IN: u16 = 1;
const ACTIVE_DNS_RESPONSE_FLAGS: u16 = DNS_FLAG_RESPONSE
    | DNS_FLAG_RECURSION_DESIRED
    | DNS_FLAG_RECURSION_AVAILABLE
    | DNS_RCODE_NOERROR;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveDnsCacheContract {
    pub qtype: u16,
    pub qclass: u16,
    pub cache_max_entries: usize,
    pub cache_key_includes_qclass: bool,
    pub packed_response_id_rewrite_required: bool,
    pub reload_snapshot_required: bool,
    pub domain_routing_owner_migration_required: bool,
    pub live_cache_restored: bool,
}

pub const fn active_dns_cache_contract() -> ActiveDnsCacheContract {
    ActiveDnsCacheContract {
        qtype: ACTIVE_DNS_QTYPE_A,
        qclass: ACTIVE_DNS_QCLASS_IN,
        cache_max_entries: DNS_CACHE_MAX_ENTRIES,
        cache_key_includes_qclass: true,
        packed_response_id_rewrite_required: true,
        reload_snapshot_required: true,
        domain_routing_owner_migration_required: true,
        live_cache_restored: false,
    }
}

pub fn active_dns_question_matches(question: &DnsQuestion, expected_qname: &str) -> bool {
    let key = DnsCacheKey::new(expected_qname, question.qtype, question.qclass);
    question.qname == key.qname
        && question.qtype == ACTIVE_DNS_QTYPE_A
        && question.qclass == ACTIVE_DNS_QCLASS_IN
}

pub fn active_dns_packet_question_matches(
    question: &DnsPacketQuestionView<'_>,
    expected_qname: &str,
) -> Result<bool, DnsError> {
    if question.qtype() != ACTIVE_DNS_QTYPE_A || question.qclass() != ACTIVE_DNS_QCLASS_IN {
        return Ok(false);
    }
    question.qname_canonical_eq_ignore_ascii_case(expected_qname)
}

pub fn build_active_dns_a_response(
    query: &[u8],
    ip: Ipv4Addr,
    ttl: u32,
) -> Result<Vec<u8>, String> {
    if query.len() < 12 {
        return Err("DNS query too short".to_owned());
    }
    let question_end = dns_question_end(query)?;
    let mut response = Vec::with_capacity(question_end + 16);
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&ACTIVE_DNS_RESPONSE_FLAGS.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..question_end]);
    response.extend_from_slice(&0xc00c_u16.to_be_bytes());
    response.extend_from_slice(&ACTIVE_DNS_QTYPE_A.to_be_bytes());
    response.extend_from_slice(&ACTIVE_DNS_QCLASS_IN.to_be_bytes());
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&ip.octets());
    Ok(response)
}

fn dns_question_end(packet: &[u8]) -> Result<usize, String> {
    let offset = crate::scan_dns_name(packet, 12, packet.len(), false)
        .map_err(|error| format!("invalid active DNS question: {error}"))?;
    if offset + 4 > packet.len() {
        return Err("DNS question missing qtype/qclass".to_owned());
    }
    Ok(offset + 4)
}

#[cfg(test)]
#[path = "../tests/unit/active/tests.rs"]
mod tests;
