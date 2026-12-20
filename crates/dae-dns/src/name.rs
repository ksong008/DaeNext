use crate::DnsError;

/// Scan an encoded name, bounding its expanded wire representation (RFC 1035).
/// `scope_end` bounds bytes consumed at the original location, not pointer targets.
#[inline]
pub fn scan_dns_name(
    packet: &[u8],
    mut offset: usize,
    mut scope_end: usize,
    compressed: bool,
) -> Result<usize, DnsError> {
    let mut consumed = None;
    // Count contiguous label bytes with offsets; compression pointer bytes
    // consume packet space but never consume the expanded-name budget.
    let mut expanded = 0usize;
    let mut segment_start = offset;
    let mut segment_end = offset.saturating_add(255).min(scope_end).min(packet.len());
    let mut jumps = 0;
    loop {
        let len = *packet.get(offset).ok_or(DnsError::UnexpectedEof)?;
        if len & 0xc0 == 0xc0 {
            if !compressed {
                return Err(DnsError::InvalidDnsName);
            }
            let second = *packet.get(offset + 1).ok_or(DnsError::UnexpectedEof)?;
            if offset + 2 > scope_end {
                return Err(DnsError::InvalidDnsName);
            }
            expanded += offset - segment_start;
            if expanded >= 255 {
                return Err(DnsError::InvalidDnsName);
            }
            consumed.get_or_insert(offset + 2);
            offset = (usize::from(len & 0x3f) << 8) | usize::from(second);
            scope_end = packet.len();
            segment_start = offset;
            segment_end = offset.saturating_add(255 - expanded).min(packet.len());
            jumps += 1;
            if jumps > 16 {
                return Err(DnsError::CompressionLoop);
            }
            continue;
        }
        if len & 0xc0 != 0 {
            return Err(DnsError::InvalidDnsName);
        }
        offset += 1 + usize::from(len);
        if offset > segment_end {
            return Err(if offset > packet.len() {
                DnsError::UnexpectedEof
            } else {
                DnsError::InvalidDnsName
            });
        }
        if len == 0 {
            return Ok(consumed.unwrap_or(offset));
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct NameLabels<'a> {
    packet: &'a [u8],
    offset: usize,
    scope_end: usize,
    compressed: bool,
    jumps: usize,
    expanded: usize,
    consumed: Option<usize>,
    done: bool,
}

impl<'a> NameLabels<'a> {
    pub(crate) const fn new(
        packet: &'a [u8],
        offset: usize,
        scope_end: usize,
        compressed: bool,
    ) -> Self {
        Self {
            packet,
            offset,
            scope_end,
            compressed,
            jumps: 0,
            expanded: 1,
            consumed: None,
            done: false,
        }
    }

    fn next_label(&mut self) -> Result<Option<&'a [u8]>, DnsError> {
        loop {
            let len = *self
                .packet
                .get(self.offset)
                .ok_or(DnsError::UnexpectedEof)?;
            if len & 0xc0 == 0xc0 {
                if !self.compressed {
                    return Err(DnsError::InvalidDnsName);
                }
                let second = *self
                    .packet
                    .get(self.offset + 1)
                    .ok_or(DnsError::UnexpectedEof)?;
                if self.offset + 2 > self.scope_end {
                    return Err(DnsError::InvalidDnsName);
                }
                self.consumed.get_or_insert(self.offset + 2);
                self.offset = (usize::from(len & 0x3f) << 8) | usize::from(second);
                self.scope_end = self.packet.len();
                self.jumps += 1;
                if self.jumps > 16 {
                    return Err(DnsError::CompressionLoop);
                }
                continue;
            }
            if len & 0xc0 != 0 {
                return Err(DnsError::InvalidDnsName);
            }
            self.offset += 1;
            let end = self.offset + usize::from(len);
            if end > self.packet.len() {
                return Err(DnsError::UnexpectedEof);
            }
            if end > self.scope_end {
                return Err(DnsError::InvalidDnsName);
            }
            if len == 0 {
                self.consumed.get_or_insert(end);
                return Ok(None);
            }
            self.expanded += 1 + usize::from(len);
            if self.expanded > 255 {
                return Err(DnsError::InvalidDnsName);
            }
            let label = &self.packet[self.offset..end];
            self.offset = end;
            return Ok(Some(label));
        }
    }
}

impl<'a> Iterator for NameLabels<'a> {
    type Item = Result<&'a [u8], DnsError>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.next_label() {
            Ok(Some(label)) => Some(Ok(label)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(error) => {
                self.done = true;
                Some(Err(error))
            }
        }
    }
}

/// Presentation-format names use decimal escapes inside labels, keeping dots
/// and arbitrary octets distinct from label separators and cache-key delimiters.
pub(crate) fn literal_byte(byte: u8) -> bool {
    matches!(byte, 0x21..=0x7e) && !matches!(byte, b'.' | b'\\' | b'|')
}

pub(crate) fn append_label(out: &mut String, label: &[u8]) {
    for &byte in label {
        let byte = byte.to_ascii_lowercase();
        if literal_byte(byte) {
            out.push(char::from(byte));
        } else {
            out.push('\\');
            out.push(char::from(b'0' + byte / 100));
            out.push(char::from(b'0' + byte / 10 % 10));
            out.push(char::from(b'0' + byte % 10));
        }
    }
}

/// Encode a presentation name. Escaped octets belong to the current label.
/// The destination is unchanged on invalid input.
pub fn encode_dns_name_into(out: &mut Vec<u8>, name: &str) -> Result<(), DnsError> {
    let input = name.as_bytes();
    let mut wire = [0_u8; 255];
    let mut length = 1;
    let mut label_start = 0;
    let mut index = 0;
    if input.is_empty() || input == b"." {
        out.push(0);
        return Ok(());
    }
    while index < input.len() {
        let mut byte = input[index];
        index += 1;
        if byte == b'.' {
            let label_len = length - label_start - 1;
            if label_len == 0 {
                return Err(DnsError::InvalidDnsName);
            }
            wire[label_start] = label_len as u8;
            if length >= 255 {
                return Err(DnsError::InvalidDnsName);
            }
            label_start = length;
            length += 1;
            if index == input.len() {
                out.extend_from_slice(&wire[..length]);
                return Ok(());
            }
            continue;
        }
        if byte == b'\\' {
            byte = *input.get(index).ok_or(DnsError::InvalidDnsName)?;
            if byte.is_ascii_digit() {
                let digits = input
                    .get(index..index + 3)
                    .ok_or(DnsError::InvalidDnsName)?;
                if !digits.iter().all(u8::is_ascii_digit) {
                    return Err(DnsError::InvalidDnsName);
                }
                let value = u16::from(digits[0] - b'0') * 100
                    + u16::from(digits[1] - b'0') * 10
                    + u16::from(digits[2] - b'0');
                byte = u8::try_from(value).map_err(|_| DnsError::InvalidDnsName)?;
                index += 3;
            } else {
                index += 1;
            }
        }
        if length >= 254 || length - label_start > 63 {
            return Err(DnsError::InvalidDnsName);
        }
        wire[length] = byte;
        length += 1;
    }
    wire[label_start] = (length - label_start - 1) as u8;
    // A root octet follows the final nonempty label.
    out.extend_from_slice(&wire[..length]);
    out.push(0);
    Ok(())
}

pub(crate) fn canonical_wire_name(wire: &[u8]) -> Result<String, DnsError> {
    let mut out = String::new();
    for label in NameLabels::new(wire, 0, wire.len(), false) {
        append_label(&mut out, label?);
        out.push('.');
    }
    if out.is_empty() {
        out.push('.');
    }
    Ok(out)
}

#[cfg(test)]
#[path = "../tests/unit/name/tests.rs"]
mod tests;
