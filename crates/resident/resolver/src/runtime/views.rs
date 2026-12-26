//! Immutable ingress policy. No runtime string parsing or per-client cache creation.
use super::*;
tokio::task_local! {pub(super) static CLIENT:IpAddr;}

#[derive(Debug, Default)]
pub(super) struct Views {
    hosts: BTreeMap<String, Rule>,
    rules: Vec<Rule>,
}

#[derive(Debug)]
pub(super) enum Action {
    Empty,
    Static(Vec<IpAddr>),
    Resolve(ResidentDnsRequestAction),
}

#[derive(Debug)]
pub(super) struct Rule {
    pub id: u32,
    ingress: Option<bool>,
    source: Option<IpPrefix>,
    suffix: String,
    kind: u16,
    pub action: Action,
    pub ecs: Option<IpPrefix>,
}

fn addresses(text: &str) -> Result<Vec<IpAddr>, String> {
    let mut ips = Vec::new();
    for raw in text.split(',') {
        let ip: IpAddr = raw
            .trim()
            .parse()
            .map_err(|_| format!("invalid static DNS address {raw}"))?;
        if ip.is_unspecified() || ip.is_multicast() || ips.len() >= 32 {
            return Err("invalid or excessive static DNS addresses".into());
        }
        if !ips.contains(&ip) {
            ips.push(ip)
        }
    }
    Ok(ips)
}

impl Views {
    pub fn compile(
        config: &Config,
        named: &named::Resolvers,
        upstreams: &ResidentDnsUpstreams,
    ) -> Result<Self, String> {
        let mut state = Self::default();
        let prefix = |text: &str| IpPrefix::parse(text).map_err(|e| e.to_string());
        let mut labels = BTreeSet::new();
        for line in &config.dns.views {
            let (label, body) = line.split_once(':').ok_or("missing DNS view name")?;
            if label.trim().is_empty() || !labels.insert(label.trim()) {
                return Err("empty or duplicate DNS view".into());
            }
            let mut parts = body.split_whitespace();
            let ingress = match parts.next() {
                Some("*") => None,
                Some("bind") => Some(true),
                Some("transparent") => Some(false),
                _ => return Err("expected DNS ingress bind, transparent or *".into()),
            };
            let source = match parts.next().ok_or("missing DNS client subnet")? {
                "*" => None,
                s => Some(prefix(s)?),
            };
            let suffix = match parts.next().ok_or("missing DNS suffix")? {
                "*" => String::new(),
                name => DnsCacheKey::new(name, 1, 1).qname,
            };
            let kind = match parts.next() {
                Some("*") => 0,
                Some("A") => 1,
                Some("AAAA") => 28,
                Some("SVCB") => 64,
                Some("HTTPS") => 65,
                _ => return Err("unsupported DNS view type".into()),
            };
            let action = match parts.next().ok_or("missing DNS view action")? {
                "empty" if matches!(kind, 28 | 64 | 65) => Action::Empty,
                value if value.starts_with("ip=") && matches!(kind, 1 | 28) => {
                    let ips = addresses(&value[3..])?;
                    if ips.iter().any(|ip| ip.is_ipv4() != (kind == 1)) {
                        return Err("static address family mismatch".into());
                    }
                    Action::Static(ips)
                }
                value => {
                    let function = named.resolve(&named::Resolvers::parse(value)?)?;
                    let action = routing::parse_request_action_function(
                        &function,
                        &upstreams.by_tag,
                        "dns.views",
                    )?;
                    if matches!(
                        action,
                        ResidentDnsRequestAction::Reject | ResidentDnsRequestAction::AsIs
                    ) {
                        return Err("DNS view requires a named upstream".into());
                    }
                    Action::Resolve(action)
                }
            };
            let ecs = parts
                .next()
                .map(|s| prefix(s.strip_prefix("ecs=").ok_or("invalid DNS view option")?))
                .transpose()?;
            if parts.next().is_some() || (ecs.is_some() && !matches!(action, Action::Resolve(_))) {
                return Err("invalid DNS view arguments".into());
            }
            state.rules.push(Rule {
                id: state.rules.len() as u32 + 1,
                ingress,
                source,
                suffix,
                kind,
                action,
                ecs,
            });
        }
        for line in &config.dns.hosts {
            let (key, values) = line.split_once(':').ok_or("missing DNS hosts name")?;
            let name = DnsCacheKey::new(key.trim(), 1, 1).qname;
            let rule = Rule {
                id: 1 + state.hosts.len() as u32 + state.rules.len() as u32,
                ingress: None,
                source: None,
                suffix: String::new(),
                kind: 0,
                action: Action::Static(addresses(values)?),
                ecs: None,
            };
            if name == "." || state.hosts.insert(name, rule).is_some() {
                return Err("invalid or duplicate DNS host".into());
            }
        }
        Ok(state)
    }

    pub fn select(&self, key: &DnsCacheKey, bind: bool) -> Option<&Rule> {
        if key.qclass != 1 || (self.rules.is_empty() && self.hosts.is_empty()) {
            return None;
        }
        let peer = CLIENT.try_with(|ip| *ip).ok();
        self.rules
            .iter()
            .find(|r| {
                r.ingress.is_none_or(|b| b == bind)
                    && r.source
                        .as_ref()
                        .is_none_or(|s| peer.is_some_and(|p| s.contains(p)))
                    && (r.kind == 0 || r.kind == key.qtype)
                    && (r.suffix.is_empty()
                        || r.suffix == key.qname
                        || key
                            .qname
                            .strip_suffix(&r.suffix)
                            .is_some_and(|s| s.ends_with('.')))
            })
            .or_else(|| {
                if matches!(key.qtype, 1 | 28) {
                    self.hosts.get(&key.qname)
                } else {
                    None
                }
            })
    }

    pub fn ecs(&self, id: u32) -> Option<&IpPrefix> {
        self.rules.get(id.checked_sub(1)? as usize)?.ecs.as_ref()
    }
}

pub(super) fn synthesize(
    request: &DnsPacketView<'_>,
    kind: u16,
    ips: &[IpAddr],
    ttl: u32,
) -> Result<Vec<u8>, String> {
    let mut wire = build_reject_response(request.packet(), request)?;
    wire.truncate(request.answer_offset());
    wire[10..12].fill(0);
    wire[2] &= !4;
    wire[3] &= !0x20;
    let mut count = 0u16;
    for ip in ips.iter().filter(|ip| ip.is_ipv4() == (kind == 1)) {
        wire.extend([0xc0, 12]);
        wire.extend(kind.to_be_bytes());
        wire.extend([0, 1]);
        wire.extend(ttl.to_be_bytes());
        match ip {
            IpAddr::V4(v) => {
                wire.extend([0, 4]);
                wire.extend(v.octets());
            }
            IpAddr::V6(v) => {
                wire.extend([0, 16]);
                wire.extend(v.octets());
            }
        }
        count += 1;
    }
    wire[6..8].copy_from_slice(&count.to_be_bytes());
    if let Some(offer) = crate::edns::inspect(request)? {
        offer.append(&mut wire, 0)
    }
    Ok(wire)
}
