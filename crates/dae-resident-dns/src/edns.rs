use dae_dns::{DNS_HEADER_LEN, DnsPacketView};

const OPT: u16 = 41;
const DO: u16 = 0x8000;
pub(crate) const UDP_LIMIT: u16 = 1232;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Edns {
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
        let fixed = dae_dns::scan_dns_name(packet, offset, packet.len(), true)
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
