use super::*;

/// Offsets refer only to this immutable wire image. Never patch EDNS flags or
/// turn zero TTLs back into positive ones. Unusual layouts use the full parser.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct WireLayout {
    question_end: u16,
    // Most packets have at most one non-zero TTL. Keep that offset
    // in the padding beside question_end instead of allocating a slice.
    first_ttl: u16,
    ttl: Option<Arc<[u16]>>,
}

impl WireLayout {
    pub(super) fn index(packet: &[u8]) -> Option<Self> {
        let view = DnsPacketView::parse(packet).ok()?;
        let mut offset = view.answer_offset();
        if !view.response()
            || view.question_count() != 1
            || dae_dns::scan_dns_name(packet, 12, offset, false).ok()? + 4 != offset
        {
            return None;
        }
        let question_end = u16::try_from(offset).ok()?;
        let count = view.answer_count()
            + usize::from(u16::from_be_bytes([packet[8], packet[9]]))
            + usize::from(u16::from_be_bytes([packet[10], packet[11]]));
        let mut first_ttl = 0;
        let mut ttl = Vec::new();
        for _ in 0..count {
            let fixed = dae_dns::scan_dns_name(packet, offset, packet.len(), true).ok()?;
            let rr = packet.get(fixed..fixed + 10)?;
            if rr[..2] != [0, 41] && rr[4..8] != [0; 4] {
                let field = u16::try_from(fixed + 4).ok()?;
                if first_ttl == 0 {
                    first_ttl = field;
                } else {
                    ttl.push(field);
                }
            }
            offset = fixed + 10 + usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        }
        (offset == packet.len()).then(|| Self {
            question_end,
            first_ttl,
            ttl: (!ttl.is_empty()).then(|| ttl.into()),
        })
    }

    pub(super) fn bytes(&self) -> usize {
        self.ttl
            .as_ref()
            .map_or(0, |v| size_of_val(v.as_ref()) + 2 * size_of::<usize>())
    }

    pub(super) fn restore(
        &self,
        request: &DnsPacketView<'_>,
        out: &mut [u8],
        remaining: u32,
    ) -> bool {
        let end = usize::from(self.question_end);
        if end == 0 {
            return dae_dns::restore_dns_response_for_request(request, out).is_ok()
                && dae_dns::cap_dns_response_ttls(out, remaining).is_ok();
        }
        let query = request.packet();
        if request.question_count() != 1
            || request.answer_offset() != end
            || !out[12..end - 4].eq_ignore_ascii_case(&query[12..end - 4])
            || out[end - 4..end] != query[end - 4..end]
        {
            return false;
        }
        out[12..end].copy_from_slice(&query[12..end]);
        out[2] = (out[2] & !1) | (query[2] & 1);
        out[3] = (out[3] & !16) | (query[3] & 16);
        if self.first_ttl == 0 {
            return true;
        }
        for &offset in
            std::iter::once(&self.first_ttl).chain(self.ttl.as_deref().unwrap_or_default())
        {
            let start = usize::from(offset);
            let field = &mut out[start..start + 4];
            let ttl = u32::from_be_bytes([field[0], field[1], field[2], field[3]]);
            field.copy_from_slice(&ttl.min(remaining).to_be_bytes());
        }
        true
    }
}
