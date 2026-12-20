use super::*;

pub(super) fn section_cache_metadata(
    response: &DnsPacketView<'_>,
    terminal: &str,
) -> Result<(Option<u32>, bool), DnsError> {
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
    let mut negative_ttl: Option<u32> = None;
    let mut extended_error = false;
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
            if section == 2 && kind == 41 && ttl >> 24 != 0 {
                extended_error = true;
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
                    negative_ttl = Some(negative_ttl.map_or(value, |old| old.min(value)));
                }
            }
            offset = end;
        }
    }
    if offset != packet.len() {
        return Err(DnsError::InvalidDnsName);
    }
    Ok((negative_ttl, extended_error))
}

pub(super) fn terminal_name(
    response: &DnsPacketView<'_>,
    qname: &str,
) -> Result<Option<String>, DnsError> {
    let mut name = qname.to_owned();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..16 {
        if !seen.insert(name.clone()) {
            return Ok(None);
        }
        let mut next = None;
        for answer in response.answers() {
            let answer = answer?;
            if let Some(target) = answer.cname_target()
                && answer.name().canonical_eq_ignore_ascii_case(&name)?
            {
                next = Some(target.to_canonical_string()?);
                break;
            }
        }
        match next {
            Some(target) => name = target,
            None => return Ok(Some(name)),
        }
    }
    Ok(None)
}

pub fn cap_dns_response_ttls(packet: &mut [u8], limit: u32) -> Result<(), DnsError> {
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
            let ttl = read_u32(packet, fixed + 4)?.min(limit);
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
#[path = "../../tests/unit/hot_path/negative/tests.rs"]
mod tests;
