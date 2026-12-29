use dns::{DNS_HEADER_LEN, DnsPacketView};

const OPT: u16 = 41;
const DO: u16 = 0x8000;
pub(crate) const UDP_LIMIT: u16 = 1232;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Edns {
    offset: usize,
    size: u16,
    pub version: u8,
    pub extended_rcode: u8,
    dnssec: bool,
}

impl Edns {
    pub fn limit(opt: Option<Self>) -> usize {
        usize::from(opt.map_or(512, |x| x.size.clamp(512, UDP_LIMIT)))
    }

    // OPT describes this exchange. Do not echo a client's options or reuse
    // the upstream's advertised receive capacity on the downstream hop.
    pub fn append(self, reply: &mut Vec<u8>, extended_rcode: u8) {
        reply[10..12].copy_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&[0, 0, OPT as u8]);
        reply.extend_from_slice(&UDP_LIMIT.to_be_bytes());
        reply.extend_from_slice(&[
            extended_rcode,
            0,
            if self.dnssec { 0x80 } else { 0 },
            0,
            0,
            0,
        ]);
    }
}

// A malformed EDNS request with an identifiable OPT gets a clean, empty
// OPT in FORMERR (RFC 6891 section 6.1.1). Never echo the bad options.
pub(crate) fn offer(view: &DnsPacketView<'_>) -> Result<Option<Edns>, Option<Edns>> {
    let mut seen = None;
    scan(view, &mut seen).map_err(|_| seen)?;
    Ok(seen)
}

pub(crate) fn inspect(view: &DnsPacketView<'_>) -> Result<Option<Edns>, String> {
    let mut seen = None;
    scan(view, &mut seen)?;
    Ok(seen)
}

fn scan(view: &DnsPacketView<'_>, opt: &mut Option<Edns>) -> Result<(), String> {
    let packet = view.packet();
    let field = |i| u16::from_be_bytes([packet[i], packet[i + 1]]);
    let mut offset = view.answer_offset();
    let before_additional = view.answer_count() + usize::from(field(8));
    for index in 0..before_additional + usize::from(field(10)) {
        let fixed = dns::scan_dns_name(packet, offset, packet.len(), true)
            .map_err(|e| format!("invalid DNS record name: {e}"))?;
        if fixed + 10 > packet.len() {
            return Err("truncated DNS record header".into());
        }
        let end = fixed + 10 + usize::from(field(fixed + 8));
        if end > packet.len() {
            return Err("truncated DNS record data".into());
        }
        if field(fixed) == OPT {
            if opt.is_some() {
                return Err("DNS packet contains more than one OPT record".into());
            }
            if index < before_additional || packet[offset] != 0 {
                return Err("invalid DNS OPT owner or section".into());
            }
            let version = packet[fixed + 5];
            *opt = Some(Edns {
                offset,
                size: field(fixed + 2),
                version,
                extended_rcode: packet[fixed + 4],
                dnssec: field(fixed + 6) & DO != 0,
            });
            if version == 0 {
                let mut pos = fixed + 10;
                while pos < end {
                    if end - pos < 4 || usize::from(field(pos + 2)) > end - pos - 4 {
                        return Err("truncated EDNS option".into());
                    }
                    pos += 4 + usize::from(field(pos + 2));
                }
            }
        }
        offset = end;
    }
    if offset != packet.len() {
        return Err("trailing bytes after DNS sections".into());
    }
    Ok(())
}

pub(crate) fn extended_rcode(response: &[u8]) -> Option<u8> {
    if response.len() < DNS_HEADER_LEN || response[10..12] == [0, 0] {
        return Some(0);
    }
    let view = DnsPacketView::parse(response).ok()?;
    inspect(&view)
        .ok()
        .map(|opt| opt.map_or(0, |x| x.extended_rcode))
}

/// Terminate only layouts with one final, uncompressed OPT. Unknown
/// extensions, signatures and additional records retain their wire semantics.
pub(crate) fn upstream_query(
    request: &DnsPacketView<'_>,
    complete: bool,
) -> Result<Option<Vec<u8>>, String> {
    let p = request.packet();
    let start = request.answer_offset();
    if p[6..12] != [0, 0, 0, 0, 0, 1] || p.len() < start + 11 || p[start..start + 3] != [0, 0, 41] {
        return Ok(None);
    }
    let Some(opt) = inspect(request)? else {
        return Ok(None);
    };
    if opt.version != 0 || opt.extended_rcode != 0 {
        return Ok(None);
    }
    let mut data = &p[start + 11..];
    let mut stripped = Vec::new();
    while !data.is_empty() {
        let kind = u16::from_be_bytes([data[0], data[1]]);
        let end = 4 + usize::from(u16::from_be_bytes([data[2], data[3]]));
        if !matches!(kind, 10..=12) {
            stripped.extend_from_slice(&data[..end]);
        }
        data = &data[end..];
    }
    let resize = complete && stripped.is_empty() && opt.size != UDP_LIMIT;
    if !resize && p.len() == start + 11 + stripped.len() {
        return Ok(None);
    }
    let mut query = p[..start + 11].to_vec();
    if resize {
        query[start + 3..start + 5].copy_from_slice(&UDP_LIMIT.to_be_bytes());
    }
    query[start + 9..start + 11].copy_from_slice(&(stripped.len() as u16).to_be_bytes());
    query.extend_from_slice(&stripped);
    Ok(Some(query))
}

/// A final OPT can be rebuilt without moving any compressed owner names.
pub(crate) fn render_opt(request: &DnsPacketView<'_>, wire: &mut Vec<u8>) -> Result<(), String> {
    let Some(offer) = inspect(request)? else {
        return Ok(());
    };
    if dns::DnsRequestReuse::from_request(request).is_none() {
        return Ok(());
    }
    let response = DnsPacketView::parse(wire).map_err(|e| e.to_string())?;
    let received = inspect(&response)?;
    let mut n = u16::from_be_bytes([wire[10], wire[11]]);
    if let Some(opt) = received {
        if opt.version != 0
            || opt.offset
                + 11
                + usize::from(u16::from_be_bytes([
                    wire[opt.offset + 9],
                    wire[opt.offset + 10],
                ]))
                != wire.len()
        {
            return Err("cannot safely terminate a non-final upstream OPT".into());
        }
        wire.truncate(opt.offset);
        n -= 1;
    }
    if wire.len() <= 65535 - 11 {
        offer.append(wire, received.map_or(0, |opt| opt.extended_rcode));
        wire[10..12].copy_from_slice(&(n + 1).to_be_bytes());
    }
    Ok(())
}

fn subnet(prefix: &::routing::IpPrefix) -> Vec<u8> {
    use std::net::IpAddr;
    let bits = prefix.bits();
    let mut data = vec![0, if prefix.addr().is_ipv4() { 1 } else { 2 }, bits, 0];
    match prefix.addr() {
        IpAddr::V4(ip) => data.extend(ip.octets()),
        IpAddr::V6(ip) => data.extend(ip.octets()),
    }
    data.truncate(4 + usize::from(bits).div_ceil(8));
    if !bits.is_multiple_of(8)
        && let Some(last) = data.last_mut()
    {
        *last &= 0xff << (8 - bits % 8);
    }
    data
}

/// Only a validated policy prefix may be disclosed to the upstream.
/// Never forward client ECS in a policy which supplies its own prefix.
pub(crate) fn ecs_query(
    request: &DnsPacketView<'_>,
    prefix: &::routing::IpPrefix,
) -> Result<Vec<u8>, String> {
    if dns::DnsRequestReuse::from_request(request).is_none() {
        return Err("ECS policy requires a plain DNS question".into());
    }
    let mut wire = request.packet().to_vec();
    if inspect(request)?.is_none() {
        wire[11] = 1;
        wire.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    }
    let option = subnet(prefix);
    let n = wire.len();
    wire[n - 2..].copy_from_slice(&((option.len() + 4) as u16).to_be_bytes());
    wire.extend([0, 8]);
    wire.extend((option.len() as u16).to_be_bytes());
    wire.extend(option);
    Ok(wire)
}

/// Return the advertised scope after verifying and removing our option.
/// RFC 7871 permits a scope longer than the submitted source prefix.
pub(crate) fn finish_ecs(
    request: &DnsPacketView<'_>,
    wire: &mut Vec<u8>,
    prefix: &::routing::IpPrefix,
) -> Result<Option<u8>, String> {
    let mut scope = None;
    let view = DnsPacketView::parse(wire).map_err(|e| e.to_string())?;
    if let Some(opt) = inspect(&view)? {
        if opt.version != 0
            || opt.extended_rcode != 0
            || opt.offset
                + 11
                + usize::from(u16::from_be_bytes([
                    wire[opt.offset + 9],
                    wire[opt.offset + 10],
                ]))
                != wire.len()
        {
            return Err("unsupported ECS response OPT".into());
        }
        let mut options = &wire[opt.offset + 11..];
        let max_bits = if prefix.addr().is_ipv4() { 32 } else { 128 };
        while !options.is_empty() {
            let end = 4 + usize::from(u16::from_be_bytes([options[2], options[3]]));
            if options[..2] == [0, 8] {
                let mut expected = subnet(prefix);
                let value = &options[4..end];
                if scope.is_some() || value.len() != expected.len() || value[3] > max_bits {
                    return Err("invalid ECS scope".into());
                }
                expected[3] = value[3];
                if value != expected {
                    return Err("ECS response subnet mismatch".into());
                }
                scope = Some(value[3]);
            }
            options = &options[end..];
        }
        let n = u16::from_be_bytes([wire[10], wire[11]]);
        wire.truncate(opt.offset);
        wire[10..12].copy_from_slice(&(n - 1).to_be_bytes());
    }
    render_opt(request, wire)?;
    Ok(scope)
}

/// A nonzero limit survives removal of the client's address. An explicit
/// zero stays on the wire as an opt-out, including on a plain upstream.
pub(crate) struct StrippedSubnet {
    pub wire: Vec<u8>,
    pub v6: bool,
    pub bits: u8,
}

/// Validate EDNS option 8 before forwarding. Only remove it from a single
/// final OPT, so no offsets in subsequent records or signatures can change.
#[cfg(test)]
pub(crate) fn client_subnet(
    request: &DnsPacketView<'_>,
    strip: bool,
) -> Result<Option<StrippedSubnet>, String> {
    inspect_client_subnet(request, strip).map(|r| r.0)
}

pub(crate) fn inspect_client_subnet(
    request: &DnsPacketView<'_>,
    strip: bool,
) -> Result<(Option<StrippedSubnet>, bool), String> {
    let Some(opt) = inspect(request)? else {
        return Ok((None, false));
    };
    let packet = request.packet();
    let start = opt.offset + 11;
    let end = start + usize::from(u16::from_be_bytes([packet[start - 2], packet[start - 1]]));
    let mut pos = start;
    let mut range = None;
    if opt.version != 0 {
        return Err("unsupported EDNS version".into());
    }
    while pos < end {
        let next = pos + 4 + usize::from(u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]));
        if packet[pos..pos + 2] == [0, 8] {
            let option = &packet[pos + 4..next];
            if range.is_some() || option.len() < 4 {
                return Err("invalid or duplicate client ECS".into());
            }
            let max = match &option[..2] {
                [0, 1] => 32,
                [0, 2] => 128,
                _ => return Err("invalid client ECS family".into()),
            };
            let bits = option[2];
            if bits > max
                || option[3] != 0
                || option.len() != 4 + usize::from(bits).div_ceil(8)
                || (!bits.is_multiple_of(8)
                    && option
                        .last()
                        .is_some_and(|last| last & (0xff >> (bits % 8)) != 0))
            {
                return Err("invalid client ECS prefix".into());
            }
            range = Some(pos..next);
        }
        pos = next;
    }
    let Some(range) = range else {
        return Ok((None, false));
    };
    if !strip {
        return Ok((None, true));
    }
    if end != packet.len()
        || request.answer_offset() != opt.offset
        || packet[6..12] != [0, 0, 0, 0, 0, 1]
    {
        return Err("cannot safely remove client ECS".into());
    }
    let bits = packet[range.start + 6];
    if bits == 0 {
        // A recursive server may derive ECS from the transport peer when
        // option 8 is absent. Preserve FAMILY and the explicit zero length.
        return Ok((None, true));
    }
    let v6 = packet[range.start + 5] == 2;
    let mut out = packet.to_vec();
    out.drain(range);
    let len = (out.len() - start) as u16;
    out[start - 2..start].copy_from_slice(&len.to_be_bytes());
    Ok((
        Some(StrippedSubnet {
            wire: out,
            v6,
            bits,
        }),
        false,
    ))
}

/// RFC 8467 counts the DNS message, excluding HTTP and stream framing.
/// Only rewrite ordinary queries with no additional RR other than a final OPT.
/// Moving a signed or compressed additional record can invalidate the packet.
pub(crate) fn pad_query(wire: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let view = DnsPacketView::parse(wire).map_err(|e| e.to_string())?;
    if wire[2] & 0xf8 != 0 || wire[4..10] != [0, 1, 0, 0, 0, 0] {
        return Ok(None);
    }
    let start = view.answer_offset();
    let mut out = match inspect(&view)? {
        None if start == wire.len() => {
            let mut out = wire.to_vec();
            out[11] = 1;
            out.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
            out
        }
        Some(opt)
            if opt.offset == start
                && opt.version == 0
                && opt.extended_rcode == 0
                && wire[10..12] == [0, 1] =>
        {
            let mut out = wire[..start + 11].to_vec();
            let mut options = &wire[start + 11..];
            while !options.is_empty() {
                let end = 4 + usize::from(u16::from_be_bytes([options[2], options[3]]));
                if options[..2] != [0, 12] {
                    out.extend_from_slice(&options[..end]);
                }
                options = &options[end..];
            }
            out
        }
        _ => return Ok(None),
    };
    let total = (out.len() + 4).next_multiple_of(128);
    if total > usize::from(u16::MAX) {
        return Ok(None);
    }
    let n = total - out.len() - 4;
    out.extend([0, 12]);
    out.extend((n as u16).to_be_bytes());
    out.resize(total, 0);
    out[start + 9..start + 11].copy_from_slice(&((total - start - 11) as u16).to_be_bytes());
    Ok(Some(out))
}

/// Remove the OPT we added when an EDNS-unaware client sent a plain query.
/// Never mask an extended response code by removing its OPT.
pub(crate) fn remove_padding_offer(wire: &mut Vec<u8>) -> Result<(), String> {
    if wire.get(10..12) == Some(&[0, 0]) {
        return Ok(());
    }
    let view = DnsPacketView::parse(wire).map_err(|e| e.to_string())?;
    if let Some(opt) = inspect(&view)? {
        let end = opt.offset
            + 11
            + usize::from(u16::from_be_bytes([
                wire[opt.offset + 9],
                wire[opt.offset + 10],
            ]));
        if end != wire.len() || opt.extended_rcode != 0 || opt.version != 0 {
            return Err("cannot safely remove upstream padding OPT".to_owned());
        }
        let n = u16::from_be_bytes([wire[10], wire[11]]);
        wire.truncate(opt.offset);
        wire[10..12].copy_from_slice(&(n - 1).to_be_bytes());
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/unit/edns.rs"]
mod tests;
