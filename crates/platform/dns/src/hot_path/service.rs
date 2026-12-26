use super::*;
use crate::DnsPacketAnswerView;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Only ServiceMode records belonging to the terminal RRset contribute.
/// Explicit targets do not change which original name selected the policy.
pub(super) fn addresses(
    view: &DnsPacketView<'_>,
    owner: &str,
    kind: u16,
) -> Result<Vec<(IpAddr, String)>, DnsError> {
    let mut ips = Vec::new();
    for answer in view.answers() {
        if let DnsPacketAnswerView::Other {
            name, qtype, rdata, ..
        } = answer?
            && qtype == kind
            && name.canonical_eq_ignore_ascii_case(owner)?
        {
            let mut addresses = Vec::new();
            if collect(rdata, &mut addresses).is_some() {
                let mut target = String::new();
                for label in crate::name::NameLabels::new(rdata, 2, rdata.len(), false) {
                    crate::name::append_label(&mut target, label?);
                    target.push('.');
                }
                if target.is_empty() {
                    target = owner.to_owned();
                }
                ips.extend(addresses.into_iter().map(|ip| (ip, target.clone())));
            }
        }
    }
    ips.sort_unstable();
    ips.dedup();
    Ok(ips)
}

fn collect(data: &[u8], ips: &mut Vec<IpAddr>) -> Option<()> {
    if data.get(..2)? == [0, 0] {
        return None;
    }
    let end = crate::scan_dns_name(data, 2, data.len(), false).ok()?;
    if end - 2 > 255 {
        return None;
    }
    let mut params = &data[end..];
    let mut previous = None;
    let mut required = 0u16;
    let mut present = 0u16;
    while !params.is_empty() {
        let key = read_u16(params, 0).ok()?;
        let len = usize::from(read_u16(params, 2).ok()?);
        let v = params.get(4..4 + len)?;
        params = &params[4 + len..];
        if previous.is_some_and(|p| key <= p) || key == 65535 {
            return None;
        }
        previous = Some(key);
        if key < 16 {
            present |= 1 << key;
        }
        match key {
            0 => {
                if len == 0 || len % 2 != 0 {
                    return None;
                }
                let mut last = 0;
                for pair in v.as_chunks::<2>().0 {
                    let k = u16::from_be_bytes([pair[0], pair[1]]);
                    if k <= last || k > 6 {
                        return None;
                    }
                    last = k;
                    required |= 1 << k;
                }
            }
            1 => {
                if len == 0 {
                    return None;
                }
                let mut list = v;
                while let Some(&n) = list.first() {
                    if n == 0 {
                        return None;
                    }
                    list = list.get(usize::from(n) + 1..)?;
                }
            }
            2 if len != 0 || present & 2 == 0 => return None,
            3 if len != 2 => return None,
            4 | 6 => {
                let size = if key == 4 { 4 } else { 16 };
                if len == 0 || len % size != 0 {
                    return None;
                }
                for raw in v.chunks_exact(size) {
                    let addr = if key == 4 {
                        let ip = Ipv4Addr::from(<[u8; 4]>::try_from(raw).ok()?);
                        if ip.is_private()
                            || ip.is_link_local()
                            || ip.is_broadcast()
                            || ip.octets()[0] == 0
                            || ip.octets()[0] >= 240
                            || ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1])
                        {
                            continue;
                        }
                        IpAddr::V4(ip)
                    } else {
                        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(raw).ok()?);
                        if ip.is_unique_local()
                            || ip.is_unicast_link_local()
                            || ip.to_ipv4().is_some()
                        {
                            continue;
                        }
                        IpAddr::V6(ip)
                    };
                    if !addr.is_unspecified() && !addr.is_multicast() && !addr.is_loopback() {
                        ips.push(addr)
                    }
                }
            }
            _ => {}
        }
    }
    (required & !present == 0).then_some(())
}
