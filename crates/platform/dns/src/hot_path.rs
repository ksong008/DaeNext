mod negative;
mod service;
pub use negative::{cap_dns_response_ttls, render_stale_ttls};

use std::net::IpAddr;

use crate::cache::{DnsCacheEntry, DnsCacheStore, effective_deadline_from_ttl};
use crate::cache_key::DnsCacheKey;
use crate::error::DnsError;
use crate::message::{DnsPacketView, DnsQuestion};

const DNS_FLAG_RESPONSE: u16 = 0x8000;
const DNS_FLAG_TRUNCATED: u16 = 0x0200;
const DNS_RCODE_MASK: u16 = 0x000f;
const DNS_RCODE_SUCCESS: u16 = 0;
const DNS_QTYPE_A: u16 = 1;
const DNS_QTYPE_AAAA: u16 = 28;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsPacketCacheHit {
    pub request_id: u16,
    pub response_len: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsResponseCachePlan {
    pub key: DnsCacheKey,
    pub entry: DnsCacheEntry,
    pub min_ttl: u32,
    pub answer_count: usize,
    pub ip_count: usize,
    pub client_ttl_zeroed: bool,
}

pub fn restore_cached_response_for_packet_question(
    store: &mut DnsCacheStore,
    now_unix: i64,
    request_packet: &[u8],
    ignore_fixed_ttl: bool,
    out: &mut Vec<u8>,
) -> Result<Option<DnsPacketCacheHit>, DnsError> {
    let request = DnsPacketView::parse(request_packet)?;
    if request.question_count() != 1 {
        return Ok(None);
    }
    let Some(question) = request.questions().next() else {
        return Ok(None);
    };
    let Some(entry) = store.lookup_packet_question(now_unix, &question, ignore_fixed_ttl)? else {
        return Ok(None);
    };
    entry.fill_packed_response_into(request.id(), out);
    if crate::restore_dns_response_for_request(&request, out).is_err() {
        out.clear();
        return Ok(None);
    }
    let remaining = entry
        .lookup_deadline(ignore_fixed_ttl)
        .saturating_sub(now_unix)
        .clamp(0, i64::from(u32::MAX)) as u32;
    cap_dns_response_ttls(out, remaining)?;
    if out.is_empty() {
        return Ok(None);
    }
    Ok(Some(DnsPacketCacheHit {
        request_id: request.id(),
        response_len: out.len(),
    }))
}

pub fn build_response_cache_plan_from_packet(
    now_unix: i64,
    response_packet: &[u8],
    fixed_domain_ttl: Option<i64>,
) -> Result<Option<DnsResponseCachePlan>, DnsError> {
    build_response_cache_plan_with_ttl(now_unix, response_packet, fixed_domain_ttl, 0)
}

/// Check the entire response before cancelling alternate upstreams. A valid
/// NXDOMAIN or NODATA is usable even without an SOA suitable for caching.
pub fn validate_candidate_sections(packet: &[u8]) -> Result<bool, DnsError> {
    let view = DnsPacketView::parse(packet)?;
    for answer in view.answers() {
        answer?;
    }
    Ok(!negative::section_cache_metadata(&view, "")?.extended_error)
}

/// Recover the actual denied endpoint when no negative cache template
/// could be built (e.g. NXDOMAIN without SOA).
pub fn uncached_alias_path(
    packet: &[u8],
    qname: &str,
) -> Result<Option<std::sync::Arc<[String]>>, DnsError> {
    let view = DnsPacketView::parse(packet)?;
    Ok(negative::alias_path(&view, qname)?
        .and_then(|(path, _)| (!path.is_empty()).then(|| path.into())))
}

pub fn build_response_cache_plan_with_ttl(
    now_unix: i64,
    response_packet: &[u8],
    fixed_domain_ttl: Option<i64>,
    cache_ttl: u32,
) -> Result<Option<DnsResponseCachePlan>, DnsError> {
    build_bounded_response_cache_plan(
        now_unix,
        response_packet,
        fixed_domain_ttl,
        cache_ttl,
        usize::MAX,
    )
}

#[derive(Default)]
struct AnswerFacts {
    min_ttl: Option<u32>,
    ips: Vec<IpAddr>,
    has_any_ip: bool,
    terminal_answer: bool,
    alias: bool,
}

impl AnswerFacts {
    fn read(view: &DnsPacketView<'_>, owner: &str, qtype: u16) -> Result<Self, DnsError> {
        let mut facts = Self::default();
        let addresses = matches!(qtype, DNS_QTYPE_A | DNS_QTYPE_AAAA);
        for rr in view.answers() {
            let rr = rr?;
            facts.alias |= rr.cname_target().is_some();
            let matched = rr.qtype() == qtype
                && (!addresses || rr.ip().is_some())
                && rr.name().canonical_eq_ignore_ascii_case(owner)?;
            if matched {
                facts.min_ttl = Some(facts.min_ttl.map_or(rr.ttl(), |old| old.min(rr.ttl())));
            }
            facts.terminal_answer |= matched;
            if let Some(ip) = rr.ip() {
                facts.has_any_ip = true;
                if !ip.is_unspecified() && (!addresses || matched) {
                    if facts.ips.is_empty() {
                        facts.ips.reserve_exact(1);
                    }
                    facts.ips.push(ip);
                }
            }
        }
        Ok(facts)
    }
}

/// Above the wire limit the plan contains routing metadata only. Callers
/// must still commit IP ownership but must not publish the empty wire data.
pub fn build_bounded_response_cache_plan(
    now_unix: i64,
    response_packet: &[u8],
    fixed_domain_ttl: Option<i64>,
    cache_ttl: u32,
    wire_limit: usize,
) -> Result<Option<DnsResponseCachePlan>, DnsError> {
    let mut disposition = RouteDisposition::Keep;
    analyze_response(
        now_unix,
        response_packet,
        fixed_domain_ttl,
        cache_ttl,
        wire_limit,
        &mut disposition,
    )
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum RouteDisposition {
    #[default]
    Keep,
    Replace,
    ClearType,
    ClearName,
}

/// Cache eligibility is independent from the lifetime of an accepted owner.
pub fn analyze_response(
    now_unix: i64,
    response_packet: &[u8],
    fixed_domain_ttl: Option<i64>,
    cache_ttl: u32,
    wire_limit: usize,
    disposition: &mut RouteDisposition,
) -> Result<Option<DnsResponseCachePlan>, DnsError> {
    *disposition = RouteDisposition::Keep;
    let flags = read_u16(response_packet, 2)?;
    if flags & DNS_FLAG_RESPONSE == 0
        || flags & DNS_FLAG_TRUNCATED != 0
        || !matches!(flags & DNS_RCODE_MASK, DNS_RCODE_SUCCESS | 3)
    {
        return Ok(None);
    }

    let response = DnsPacketView::parse(response_packet)?;
    if response.question_count() != 1 {
        return Ok(None);
    }
    let Some(question) = response.questions().next() else {
        return Ok(None);
    };
    let qname = question.qname_to_canonical_string()?;
    let cache_host = qname.trim_end_matches('.');
    if cache_host.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    let mut answers = AnswerFacts::read(&response, &qname, question.qtype())?;
    let aliases = if answers.alias && question.qtype() != 5 {
        let Some((path, ttl)) = negative::alias_path(&response, &qname)? else {
            return Ok(None);
        };
        if let Some(name) = path.last() {
            answers = AnswerFacts::read(&response, name, question.qtype())?;
            answers.min_ttl = Some(ttl.min(answers.min_ttl.unwrap_or(u32::MAX)));
            Some(std::sync::Arc::<[String]>::from(path))
        } else {
            // All CNAMEs belong to unrelated owners. Keep the original facts.
            answers.alias = false;
            None
        }
    } else {
        None
    };
    let terminal = aliases
        .as_deref()
        .and_then(|path| path.last())
        .map(String::as_str);
    let authority = negative::section_cache_metadata(&response, terminal.unwrap_or(&qname))?;
    use negative::AnswerKind;
    let kind = authority.classify(
        flags & DNS_RCODE_MASK == 3,
        answers.terminal_answer,
        answers.alias,
    );
    let AnswerFacts {
        has_any_ip,
        ips,
        min_ttl,
        ..
    } = answers;
    let answer_count = response.answer_count();
    match kind {
        AnswerKind::Invalid | AnswerKind::Referral | AnswerKind::UnresolvedAlias => {
            return Ok(None);
        }
        AnswerKind::Positive => {}
        AnswerKind::NoData | AnswerKind::NxDomain => {
            if has_any_ip {
                return Ok(None);
            }
            *disposition = if kind == AnswerKind::NxDomain && !answers.alias {
                RouteDisposition::ClearName
            } else {
                RouteDisposition::ClearType
            };
            let Some(ttl) = authority.negative_ttl else {
                return Ok(None);
            };
            let ttl = min_ttl.map_or(ttl, |answer_ttl: u32| answer_ttl.min(ttl));
            let fixed = fixed_domain_ttl.map(|fixed| fixed.max(0).min(i64::from(ttl)));
            if ttl == 0 || fixed == Some(0) {
                return Ok(None);
            }
            let mut plan = build_negative_response_cache_plan(
                now_unix,
                (response_packet.len() <= wire_limit).then_some(response_packet),
                &response,
                qname,
                ttl,
                fixed,
            )?;
            if let Some(value) = &mut plan {
                value.entry.aliases = aliases;
            }
            return Ok(plan);
        }
    }
    let Some(min_ttl) = min_ttl else {
        return Ok(None);
    };

    *disposition = RouteDisposition::Replace;
    let client_ttl_zeroed = matches!(question.qtype(), DNS_QTYPE_A | DNS_QTYPE_AAAA);
    let packed_response = if response_packet.len() <= wire_limit {
        normalized_packed_response(response_packet, &response, client_ttl_zeroed)?
    } else {
        Vec::new()
    };
    let positive_ttl = fixed_domain_ttl
        .filter(|_| min_ttl != 0)
        .or_else(|| (cache_ttl != 0 && min_ttl != 0).then_some(i64::from(cache_ttl)));
    let (deadline_unix, original_deadline_unix) =
        effective_deadline_from_ttl(now_unix, i64::from(min_ttl), positive_ttl);
    let key = DnsCacheKey {
        view_id: 0,
        ecs_tag: 0,
        qname,
        qtype: question.qtype(),
        qclass: question.qclass(),
    };
    let mut entry = DnsCacheEntry::new(deadline_unix, original_deadline_unix);
    entry.route_owner_key = key.to_string();
    entry.ips = ips;
    if matches!(question.qtype(), 64 | 65) && question.qclass() == 1 {
        let (hints, targets): (Vec<_>, Vec<_>) =
            service::addresses(&response, terminal.unwrap_or(&key.qname), question.qtype())?
                .into_iter()
                .unzip();
        entry.ips = hints;
        entry.hint_targets = Some(targets.into_boxed_slice());
        if !entry.ips.is_empty() {
            // One RRset is replaced as a whole. Never extend its address
            // hints through a fixed TTL override or a stale cache hit.
            let until = now_unix.saturating_add(i64::from(min_ttl.min(15)));
            entry.deadline_unix = entry.deadline_unix.min(until);
            entry.original_deadline_unix = entry.original_deadline_unix.min(until);
        }
    }
    entry.aliases = aliases;
    entry.has_any_ip = has_any_ip || !entry.ips.is_empty();
    entry.packed_response = packed_response;

    Ok(Some(DnsResponseCachePlan {
        ip_count: entry.ips.len(),
        entry,
        key,
        min_ttl,
        answer_count,
        client_ttl_zeroed,
    }))
}

fn build_negative_response_cache_plan(
    now_unix: i64,
    response_packet: Option<&[u8]>,
    response: &DnsPacketView<'_>,
    qname: String,
    min_ttl: u32,
    fixed_domain_ttl: Option<i64>,
) -> Result<Option<DnsResponseCachePlan>, DnsError> {
    let mut packed_response = Vec::new();
    if let Some(packet) = response_packet {
        packed_response = normalized_packed_response(packet, response, false)?;
        cap_dns_response_ttls(&mut packed_response, min_ttl)?;
    }
    let (deadline_unix, original_deadline_unix) =
        effective_deadline_from_ttl(now_unix, i64::from(min_ttl), fixed_domain_ttl);
    let question = response
        .questions()
        .next()
        .ok_or(DnsError::InvalidDnsName)?;
    let key = DnsCacheKey::new(&qname, question.qtype(), question.qclass());
    let mut entry = DnsCacheEntry::new(deadline_unix, original_deadline_unix);
    entry.route_owner_key = key.to_string();
    entry.packed_response = packed_response;
    Ok(Some(DnsResponseCachePlan {
        ip_count: 0,
        entry,
        key,
        min_ttl,
        answer_count: response.answer_count(),
        client_ttl_zeroed: false,
    }))
}

pub fn cache_plan_question(plan: &DnsResponseCachePlan) -> DnsQuestion {
    DnsQuestion::new(&plan.key.qname, plan.key.qtype, plan.key.qclass)
}

fn normalized_packed_response(
    packet: &[u8],
    view: &DnsPacketView<'_>,
    zero_answer_ttl: bool,
) -> Result<Vec<u8>, DnsError> {
    let mut out = packet.to_vec();
    if out.len() < 2 {
        return Err(DnsError::PacketTooShort);
    }
    out[0] = 0;
    out[1] = 0;
    if zero_answer_ttl {
        zero_answer_ttls(&mut out, view.answer_offset(), view.answer_count())?;
    }
    Ok(out)
}

fn zero_answer_ttls(
    packet: &mut [u8],
    mut offset: usize,
    answer_count: usize,
) -> Result<(), DnsError> {
    for _ in 0..answer_count {
        let name_end = scan_name(packet, offset, 0)?;
        let ttl_offset = name_end + 4;
        let rdlen_offset = name_end + 8;
        if rdlen_offset + 2 > packet.len() || ttl_offset + 4 > packet.len() {
            return Err(DnsError::UnexpectedEof);
        }
        packet[ttl_offset..ttl_offset + 4].copy_from_slice(&0_u32.to_be_bytes());
        let rdlen = read_u16(packet, rdlen_offset)? as usize;
        offset = name_end + 10 + rdlen;
        if offset > packet.len() {
            return Err(DnsError::UnexpectedEof);
        }
    }
    Ok(())
}

fn scan_name(packet: &[u8], offset: usize, _depth: usize) -> Result<usize, DnsError> {
    crate::scan_dns_name(packet, offset, packet.len(), true)
}

fn read_u16(packet: &[u8], offset: usize) -> Result<u16, DnsError> {
    if offset + 2 > packet.len() {
        return Err(DnsError::UnexpectedEof);
    }
    Ok(u16::from_be_bytes([packet[offset], packet[offset + 1]]))
}

#[cfg(test)]
#[path = "../tests/unit/hot_path.rs"]
mod tests;
