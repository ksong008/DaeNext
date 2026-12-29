//! User-controlled EDNS Client Subnet settings. Old DNS sections opt out.
use super::Dns;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub enum Mode {
    #[default]
    Off,
    Auto,
    Direct,
    ProxyGroup(String),
    Node(String),
    Manual {
        v4: Option<Prefix>,
        v6: Option<Prefix>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Prefix(pub IpAddr, pub u8);

/// Public unicast only, including for the address actually dialed by the probe.
pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(a, 0 | 10 | 127 | 224..=255)
                && !matches!(
                    (a, b),
                    (100, 64..=127) | (169, 254) | (172, 16..=31) | (192, 168) | (198, 18..=19)
                )
                && !matches!(
                    (a, b, c),
                    (192, 0, 0 | 2) | (192, 88, 99) | (198, 51, 100) | (203, 0, 113)
                )
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}

impl Prefix {
    pub fn masked(ip: IpAddr, bits: u8) -> Result<Self, String> {
        let addr = match ip {
            IpAddr::V4(v) if (1..=24).contains(&bits) => {
                IpAddr::V4(Ipv4Addr::from(u32::from(v) & (u32::MAX << (32 - bits))))
            }
            IpAddr::V6(v) if (1..=56).contains(&bits) => {
                IpAddr::V6(Ipv6Addr::from(u128::from(v) & (u128::MAX << (128 - bits))))
            }
            _ => return Err("dns.ecs expects IPv4 /1..24 or IPv6 /1..56".into()),
        };
        Ok(Self(addr, bits))
    }
}

/// Parse one concrete target. Inheritance is resolved by the enclosing layer.
pub fn mode(value: &str) -> Result<Mode, String> {
    let value = value.trim();
    for (kind, build) in [
        ("proxy_group:", Mode::ProxyGroup as fn(String) -> Mode),
        ("node:", Mode::Node),
    ] {
        if let Some(name) = value.strip_prefix(kind) {
            if name.is_empty()
                || name.len() > 255
                || name.trim() != name
                || name
                    .chars()
                    .any(|c| c.is_control() || "@#'\\\"(),/".contains(c))
            {
                return Err("dns.ecs invalid outbound reference".into());
            }
            return Ok(build(name.into()));
        }
    }
    let manual;
    let value = if let Some(rest) = value.strip_prefix("manual:") {
        manual = format!("manual {}", rest.replace(',', " "));
        &manual
    } else {
        value
    };
    let mut fields = value.split_whitespace();
    match fields.next() {
        Some("off") if fields.next().is_none() => Ok(Mode::Off),
        Some("direct") if fields.next().is_none() => Ok(Mode::Direct),
        Some("auto" | "upstream_egress") if fields.next().is_none() => Ok(Mode::Auto),
        Some("manual") => {
            let (mut v4, mut v6) = (None, None);
            for raw in fields {
                let (host, mask) = raw
                    .split_once('/')
                    .map_or((raw, None), |(a, m)| (a, Some(m)));
                let ip: IpAddr = host.parse().map_err(|_| "dns.ecs invalid manual address")?;
                if !public_ip(ip) {
                    return Err("dns.ecs requires a public IP address".into());
                }
                let bits = mask
                    .map(str::parse::<u8>)
                    .transpose()
                    .map_err(|_| "dns.ecs invalid mask")?
                    .unwrap_or(if ip.is_ipv4() { 24 } else { 56 });
                let slot = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
                if slot.replace(Prefix::masked(ip, bits)?).is_some() {
                    return Err("dns.ecs duplicate address family".into());
                }
            }
            if v4.is_none() && v6.is_none() {
                return Err("dns.ecs manual needs a prefix".into());
            }
            Ok(Mode::Manual { v4, v6 })
        }
        _ => Err("invalid dns.ecs target".into()),
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub enabled: bool,
    pub strip: bool,
    pub default: Mode,
    pub overrides: BTreeMap<String, Mode>,
    pub direct: Option<String>,
    pub proxy: Option<String>,
    pub interval: u64,
    pub bits4: u8,
    pub bits6: u8,
}

fn validate_source(authority: &str, bootstrap: bool) -> Result<(), String> {
    let invalid = "invalid dns.ecs HTTPS authority";
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or(invalid)?;
        host.parse::<Ipv6Addr>().map_err(|_| invalid)?;
        (
            host,
            if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':').ok_or(invalid)?)
            },
        )
    } else {
        authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)))
    };
    if port.is_some_and(|p| {
        !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().unwrap_or_default() == 0
    }) {
        return Err(invalid.into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !public_ip(ip) {
            return Err("dns.ecs requires a public HTTPS endpoint".into());
        }
    } else {
        if !bootstrap {
            return Err("dns.ecs probe names require dns.bootstrap".into());
        }
        if host.len() > 253
            || host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(invalid.into());
        }
    }
    Ok(())
}

impl Settings {
    pub fn parse(dns: &Dns) -> Result<Self, String> {
        let mut s = Self {
            enabled: false,
            strip: false,
            default: Mode::Off,
            overrides: BTreeMap::new(),
            direct: None,
            proxy: None,
            interval: 600,
            bits4: 24,
            bits6: 56,
        };
        let mut seen = std::collections::BTreeSet::new();
        for line in &dns.ecs {
            let (key, value) = line.split_once(':').ok_or("dns.ecs expects key: value")?;
            let (key, value) = (key.trim(), value.trim());
            if !seen.insert(key) {
                return Err(format!("duplicate dns.ecs field {key}"));
            }
            let number = || value.parse::<u8>().map_err(|_| "invalid dns.ecs mask");
            match key {
                "enabled" => {
                    s.enabled = value
                        .parse()
                        .map_err(|_| "dns.ecs enabled expects true or false")?
                }
                "client" => {
                    s.strip = match value {
                        "keep" => false,
                        "strip" => true,
                        _ => return Err("dns.ecs client expects keep or strip".into()),
                    }
                }
                "default" => s.default = mode(value)?,
                "ipv4" => s.bits4 = number()?,
                "ipv6" => s.bits6 = number()?,
                "refresh" => s.interval = value.parse().map_err(|_| "invalid dns.ecs refresh")?,
                "direct_probe" | "proxy_probe" => {
                    let url = value
                        .strip_prefix("https://")
                        .ok_or("dns.ecs probe must use https")?;
                    let host = url.split('/').next().unwrap_or_default();
                    if host.is_empty()
                        || url.len() > 1024
                        || !url.bytes().all(|b| b.is_ascii_graphic())
                        || url.contains(['@', '#', '?', '\\', '\'', '"'])
                    {
                        return Err("invalid dns.ecs probe URL".into());
                    }
                    validate_source(host, dns.bootstrap.is_some())?;
                    if key == "direct_probe" {
                        s.direct = Some(value.into())
                    } else {
                        s.proxy = Some(value.into())
                    }
                }
                _ => {
                    let tag = key
                        .strip_prefix("upstream.")
                        .ok_or_else(|| format!("unknown dns.ecs field {key}"))?;
                    if tag.is_empty()
                        || !dns
                            .upstream
                            .iter()
                            .any(|v| v.split_once(':').is_some_and(|(n, _)| n == tag))
                    {
                        return Err(format!("unknown dns.ecs upstream {tag}"));
                    }
                    if value != "inherit" {
                        s.overrides.insert(tag.to_owned(), mode(value)?);
                    }
                }
            }
        }
        if !(1..=24).contains(&s.bits4)
            || !(1..=56).contains(&s.bits6)
            || !(60..=3600).contains(&s.interval)
        {
            return Err("invalid dns.ecs mask or refresh interval".into());
        }
        for target in std::iter::once(&s.default).chain(s.overrides.values()) {
            s.validate(target)?;
        }
        Ok(s)
    }

    pub fn validate(&self, target: &Mode) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        match target {
            Mode::Auto if self.direct.is_none() && self.proxy.is_none() => {
                Err("dns.ecs auto needs a trusted HTTPS probe".into())
            }
            Mode::Direct if self.direct.is_none() => {
                Err("dns.ecs direct needs direct_probe".into())
            }
            Mode::ProxyGroup(_) | Mode::Node(_) if self.proxy.is_none() => {
                Err("dns.ecs proxy target needs proxy_probe".into())
            }
            _ => Ok(()),
        }
    }

    pub fn for_tag(&self, tag: &str) -> &Mode {
        self.overrides.get(tag).unwrap_or(&self.default)
    }
}

use crate::{DynamicFunctionValue, Function};

pub fn route(f: &Function) -> Result<Option<(&str, Option<Mode>)>, String> {
    if f.name != "route" || f.params.is_empty() {
        return Ok(None);
    }
    let [target, ecs] = f.params.as_slice() else {
        return Err("expected route(resolver, ecs:'target')".into());
    };
    if f.not
        || !target.key.is_empty()
        || target.val.is_empty()
        || matches!(target.val.as_str(), "asis" | "reject")
        || ecs.key != "ecs"
        || f.params
            .iter()
            .any(|p| !p.annotation.is_empty() || !p.and_functions.is_empty())
    {
        return Err("invalid DNS ECS route action".into());
    }
    let mode = if ecs.val == "inherit" {
        None
    } else {
        Some(mode(&ecs.val)?)
    };
    Ok(Some((&target.val, mode)))
}

/// Include egresses referenced only by DNS when materializing a runtime.
pub fn groups(dns: &Dns) -> Result<std::collections::BTreeSet<String>, String> {
    let mut names = std::collections::BTreeSet::new();
    if dns.ecs.is_empty() {
        return Ok(names);
    }
    let settings = Settings::parse(dns)?;
    if !settings.enabled {
        return Ok(names);
    }
    let mut add = |m: &Mode| {
        if let Mode::ProxyGroup(name) = m {
            names.insert(name.clone());
        }
    };
    add(&settings.default);
    for mode in settings.overrides.values() {
        add(mode);
    }
    let request = &dns.routing.request;
    let fallback = match &request.fallback {
        DynamicFunctionValue::Function(f) => std::slice::from_ref(f),
        DynamicFunctionValue::FunctionList(list) => list.as_slice(),
        _ => &[],
    };
    for f in request.rules.iter().map(|r| &r.outbound).chain(fallback) {
        if let Some((_, Some(mode))) = route(f)? {
            settings.validate(&mode)?;
            add(&mode);
        }
    }
    Ok(names)
}
