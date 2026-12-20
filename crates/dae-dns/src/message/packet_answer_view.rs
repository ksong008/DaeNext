use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::DnsError;
use crate::name::NameLabels;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsPacketNameView<'a> {
    packet: &'a [u8],
    offset: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsPacketAnswerView<'a> {
    A {
        name: DnsPacketNameView<'a>,
        ttl: u32,
        addr: Ipv4Addr,
    },
    Aaaa {
        name: DnsPacketNameView<'a>,
        ttl: u32,
        addr: Ipv6Addr,
    },
    Cname {
        name: DnsPacketNameView<'a>,
        ttl: u32,
        target: DnsPacketNameView<'a>,
    },
    Other {
        name: DnsPacketNameView<'a>,
        qtype: u16,
        ttl: u32,
        rdata: &'a [u8],
    },
}

#[derive(Clone, Debug)]
pub struct DnsPacketAnswerIter<'a> {
    packet: &'a [u8],
    offset: usize,
    remaining: u16,
}

impl<'a> DnsPacketAnswerIter<'a> {
    pub(super) const fn new(packet: &'a [u8], offset: usize, remaining: u16) -> Self {
        Self {
            packet,
            offset,
            remaining,
        }
    }
}

impl<'a> DnsPacketNameView<'a> {
    pub(super) const fn new(packet: &'a [u8], offset: usize) -> Self {
        Self { packet, offset }
    }

    pub fn canonical_eq_ignore_ascii_case(&self, candidate: &str) -> Result<bool, DnsError> {
        if candidate.contains('\\') || candidate.trim() == "." {
            return Ok(self.to_canonical_string()? == crate::canonical_name_lowercase(candidate));
        }
        let trimmed = candidate.trim().trim_end_matches('.');
        let mut candidate_labels = trimmed.split('.');
        let mut saw_candidate_label = false;
        for label in self.labels() {
            let label = label?;
            let Some(candidate_label) = candidate_labels.next() else {
                return Ok(false);
            };
            saw_candidate_label = true;
            if !label.eq_ignore_ascii_case(candidate_label.as_bytes()) {
                return Ok(false);
            }
        }
        Ok(candidate_labels.next().is_none() && (saw_candidate_label || trimmed.is_empty()))
    }

    pub fn to_canonical_string(self) -> Result<String, DnsError> {
        let mut out = String::new();
        for label in self.labels() {
            let label = label?;
            if !out.is_empty() {
                out.push('.');
            }
            crate::name::append_label(&mut out, label);
        }
        out.push('.');
        Ok(out)
    }

    fn labels(self) -> NameLabels<'a> {
        NameLabels::new(self.packet, self.offset, self.packet.len(), true)
    }
}

impl DnsPacketAnswerView<'_> {
    pub const fn ttl(&self) -> u32 {
        match self {
            Self::A { ttl, .. }
            | Self::Aaaa { ttl, .. }
            | Self::Cname { ttl, .. }
            | Self::Other { ttl, .. } => *ttl,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::A { addr, .. } => Some(IpAddr::V4(*addr)),
            Self::Aaaa { addr, .. } => Some(IpAddr::V6(*addr)),
            _ => None,
        }
    }

    pub const fn kind(&self) -> &'static str {
        match self {
            Self::A { .. } => "A",
            Self::Aaaa { .. } => "AAAA",
            Self::Cname { .. } => "CNAME",
            Self::Other { .. } => "OTHER",
        }
    }

    pub const fn qtype(&self) -> u16 {
        match self {
            Self::A { .. } => 1,
            Self::Aaaa { .. } => 28,
            Self::Cname { .. } => 5,
            Self::Other { qtype, .. } => *qtype,
        }
    }

    pub const fn name(&self) -> DnsPacketNameView<'_> {
        match self {
            Self::A { name, .. }
            | Self::Aaaa { name, .. }
            | Self::Cname { name, .. }
            | Self::Other { name, .. } => *name,
        }
    }

    pub const fn cname_target(&self) -> Option<DnsPacketNameView<'_>> {
        match self {
            Self::Cname { target, .. } => Some(*target),
            _ => None,
        }
    }
}

impl<'a> Iterator for DnsPacketAnswerIter<'a> {
    type Item = Result<DnsPacketAnswerView<'a>, DnsError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;

        let name_offset = self.offset;
        let name_end = match scan_name(self.packet, self.offset, 0, self.packet.len()) {
            Ok(offset) => offset,
            Err(err) => return Some(Err(err)),
        };
        let qtype = match read_u16(self.packet, name_end) {
            Ok(value) => value,
            Err(err) => return Some(Err(err)),
        };
        let qclass = match read_u16(self.packet, name_end + 2) {
            Ok(value) => value,
            Err(err) => return Some(Err(err)),
        };
        let ttl = match read_u32(self.packet, name_end + 4) {
            Ok(value) => value,
            Err(err) => return Some(Err(err)),
        };
        let rdlen = match read_u16(self.packet, name_end + 8) {
            Ok(value) => value as usize,
            Err(err) => return Some(Err(err)),
        };
        let rdata_offset = name_end + 10;
        let rdata_end = rdata_offset + rdlen;
        if rdata_end > self.packet.len() {
            return Some(Err(DnsError::UnexpectedEof));
        }
        self.offset = rdata_end;

        let name = DnsPacketNameView::new(self.packet, name_offset);
        let answer = match (qtype, qclass, rdlen) {
            (1, 1, 4) => DnsPacketAnswerView::A {
                name,
                ttl,
                addr: Ipv4Addr::new(
                    self.packet[rdata_offset],
                    self.packet[rdata_offset + 1],
                    self.packet[rdata_offset + 2],
                    self.packet[rdata_offset + 3],
                ),
            },
            (28, 1, 16) => {
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(&self.packet[rdata_offset..rdata_end]);
                DnsPacketAnswerView::Aaaa {
                    name,
                    ttl,
                    addr: Ipv6Addr::from(octets),
                }
            }
            (5, 1, _) => {
                match scan_name(self.packet, rdata_offset, 0, rdata_end) {
                    Ok(consumed) if consumed <= rdata_end => {}
                    Ok(_) | Err(_) => return Some(Err(DnsError::InvalidDnsName)),
                }
                DnsPacketAnswerView::Cname {
                    name,
                    ttl,
                    target: DnsPacketNameView::new(self.packet, rdata_offset),
                }
            }
            _ => DnsPacketAnswerView::Other {
                name,
                qtype,
                ttl,
                rdata: &self.packet[rdata_offset..rdata_end],
            },
        };
        Some(Ok(answer))
    }
}

fn scan_name(
    packet: &[u8],
    offset: usize,
    _depth: usize,
    scope_end: usize,
) -> Result<usize, DnsError> {
    crate::scan_dns_name(packet, offset, scope_end, true)
}

fn read_u16(packet: &[u8], offset: usize) -> Result<u16, DnsError> {
    if offset + 2 > packet.len() {
        return Err(DnsError::UnexpectedEof);
    }
    Ok(u16::from_be_bytes([packet[offset], packet[offset + 1]]))
}

fn read_u32(packet: &[u8], offset: usize) -> Result<u32, DnsError> {
    if offset + 4 > packet.len() {
        return Err(DnsError::UnexpectedEof);
    }
    Ok(u32::from_be_bytes([
        packet[offset],
        packet[offset + 1],
        packet[offset + 2],
        packet[offset + 3],
    ]))
}

#[cfg(test)]
#[path = "../../tests/unit/message/packet_answer_view/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/message/packet_answer_view/rdlength_boundary_tests.rs"]
mod rdlength_boundary_tests;
