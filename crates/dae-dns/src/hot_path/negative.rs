use super::*;

/// Wire facts only. In particular, a missing SOA does not turn a
/// referral or a partially resolved alias into a confirmed negative.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum AnswerKind {
    Positive,
    NxDomain,
    NoData,
    Referral,
    UnresolvedAlias,
    Invalid,
}

#[derive(Default)]
pub(super) struct Authority {
    pub negative_ttl: Option<u32>,
    pub extended_error: bool,
    nameservers: bool,
    unrelated_soa: bool,
}

impl Authority {
    pub(super) fn classify(&self, nx: bool, terminal_answer: bool, alias: bool) -> AnswerKind {
        if self.extended_error || self.unrelated_soa {
            AnswerKind::Invalid
        } else if nx {
            AnswerKind::NxDomain
        } else if terminal_answer {
            AnswerKind::Positive
        } else if self.negative_ttl.is_none() && self.nameservers {
            AnswerKind::Referral
        } else if self.negative_ttl.is_none() && alias {
            AnswerKind::UnresolvedAlias
        } else {
            AnswerKind::NoData
        }
    }
}

pub(super) fn section_cache_metadata(
    response: &DnsPacketView<'_>,
    terminal: &str,
) -> Result<Authority, DnsError> {
    let packet = response.packet();
    let counts = [
        response.answer_count(),
        usize::from(read_u16(packet, 8)?),
        usize::from(read_u16(packet, 10)?),
    ];
    let qclass = response
        .questions()
        .next()
        .ok_or(DnsError::InvalidDnsName)?
        .qclass();
    let mut offset = response.answer_offset();
    let mut authority = Authority::default();
    for (section, count) in counts.into_iter().enumerate() {
        for _ in 0..count {
            let owner_offset = offset;
            let fixed = crate::scan_dns_name(packet, offset, packet.len(), true)?;
            let kind = read_u16(packet, fixed)?;
            let class = read_u16(packet, fixed + 2)?;
            let ttl = read_u32(packet, fixed + 4)?;
            let start = fixed + 10;
            let end = start + usize::from(read_u16(packet, fixed + 8)?);
            if end > packet.len() {
                return Err(DnsError::UnexpectedEof);
            }
            if section == 0
                && (class != qclass
                    || (kind == 1 && end - start != 4)
                    || (kind == 28 && end - start != 16))
            {
                return Err(DnsError::InvalidDnsName);
            }
            if section == 2 && kind == 41 && ttl >> 24 != 0 {
                authority.extended_error = true;
            }
            if section == 1 && kind == 2 && class == qclass {
                authority.nameservers = true;
            }
            if section == 1 && kind == 6 && class == qclass {
                let mut owner = String::new();
                for label in crate::name::NameLabels::new(packet, owner_offset, packet.len(), true)
                {
                    crate::name::append_label(&mut owner, label?);
                    owner.push('.');
                }
                if owner.is_empty() {
                    owner.push('.');
                }
                let in_zone = owner == "."
                    || terminal == owner
                    || terminal
                        .strip_suffix(&owner)
                        .is_some_and(|prefix| prefix.ends_with('.'));
                let mname_end = crate::scan_dns_name(packet, start, end, true)?;
                let rname_end = crate::scan_dns_name(packet, mname_end, end, true)?;
                if rname_end + 20 != end {
                    return Err(DnsError::InvalidDnsName);
                }
                if in_zone {
                    let value = ttl.min(read_u32(packet, rname_end + 16)?);
                    authority.negative_ttl =
                        Some(authority.negative_ttl.map_or(value, |old| old.min(value)));
                } else {
                    authority.unrelated_soa = true;
                }
            }
            offset = end;
        }
    }
    if offset != packet.len() {
        return Err(DnsError::InvalidDnsName);
    }
    Ok(authority)
}

/// Follow only CNAMEs rooted at this question. Reject conflicting targets,
/// address data at an alias, cycles and excessively deep chains. RR order
/// is immaterial. The TTL comes only from links on this path.
pub(super) fn alias_path(
    response: &DnsPacketView<'_>,
    qname: &str,
) -> Result<Option<(Vec<String>, u32)>, DnsError> {
    let mut path = Vec::new();
    let mut ttl = u32::MAX;
    loop {
        let owner = path.last().map_or(qname, String::as_str);
        let mut next = None;
        let mut has_data = false;
        for answer in response.answers() {
            let answer = answer?;
            if !answer.name().canonical_eq_ignore_ascii_case(owner)? {
                continue;
            }
            if let Some(target) = answer.cname_target() {
                let target = target.to_canonical_string()?;
                if next.as_ref().is_some_and(|name| name != &target) {
                    return Ok(None);
                }
                next = Some(target);
                ttl = ttl.min(answer.ttl());
            } else if matches!(answer.qtype(), 1 | 28 | 64 | 65) {
                has_data = true;
            }
        }
        let Some(target) = next else {
            return Ok(Some((path, ttl)));
        };
        if has_data || path.len() >= 16 || target == qname || path.contains(&target) {
            return Ok(None);
        }
        path.push(target);
    }
}

pub fn cap_dns_response_ttls(packet: &mut [u8], limit: u32) -> Result<(), DnsError> {
    adjust_ttls(packet, limit, false)
}

pub fn render_stale_ttls(packet: &mut [u8], ttl: u32) -> Result<(), DnsError> {
    adjust_ttls(packet, ttl, true)?;
    packet[3] &= !0x20;
    Ok(())
}

fn adjust_ttls(packet: &mut [u8], limit: u32, stale: bool) -> Result<(), DnsError> {
    let view = DnsPacketView::parse(packet)?;
    let mut offset = view.answer_offset();
    let count = view.answer_count()
        + usize::from(read_u16(packet, 8)?)
        + usize::from(read_u16(packet, 10)?);
    for _ in 0..count {
        let fixed = crate::scan_dns_name(packet, offset, packet.len(), true)?;
        let kind = read_u16(packet, fixed)?;
        let end = fixed + 10 + usize::from(read_u16(packet, fixed + 8)?);
        if end > packet.len() {
            return Err(DnsError::UnexpectedEof);
        }
        if kind != 41 {
            let ttl = if stale {
                limit
            } else {
                read_u32(packet, fixed + 4)?.min(limit)
            };
            packet[fixed + 4..fixed + 8].copy_from_slice(&ttl.to_be_bytes());
        }
        offset = end;
    }
    Ok(())
}

fn read_u32(packet: &[u8], offset: usize) -> Result<u32, DnsError> {
    let raw = packet
        .get(offset..offset + 4)
        .ok_or(DnsError::UnexpectedEof)?;
    Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

#[cfg(test)]
#[path = "../../tests/unit/hot_path/negative.rs"]
mod tests;
