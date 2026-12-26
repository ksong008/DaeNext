use super::parser::{BorrowedMode, borrowed, parse_dns};
use super::{Dns, Section};
use std::net::{IpAddr, SocketAddr};

pub fn parse_dns_address(value: &str) -> Result<SocketAddr, String> {
    let invalid = || "must be a unicast IPv4:port or [IPv6]:port with a nonzero port".to_owned();
    let addr = value.parse::<SocketAddr>().map_err(|_| invalid())?;
    let ip = addr.ip().to_canonical();
    if addr.port() == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        || value.contains('%')
    {
        return Err(invalid());
    }
    Ok(addr)
}

impl Dns {
    pub(super) fn check_bootstrap_listener(&self) -> Result<(), String> {
        let Some(resolver) = self.bootstrap else {
            return Ok(());
        };
        self.check_resolver_listener(resolver, "dns.bootstrap", true)
    }

    pub(super) fn check_resolver_listener(
        &self,
        resolver: SocketAddr,
        field: &str,
        udp_only: bool,
    ) -> Result<(), String> {
        let mut bind = self.bind.trim();
        if let Some((scheme, addr)) = bind.split_once("://") {
            if udp_only && !scheme.split('+').any(|part| part == "udp") {
                return Ok(());
            }
            bind = addr;
        }
        if let Ok(listener) = bind.parse::<SocketAddr>() {
            let local = listener.ip().to_canonical();
            let remote = resolver.ip().to_canonical();
            if listener.port() == resolver.port()
                && (local == remote
                    || (local.is_unspecified()
                        && remote.is_loopback()
                        && (local.is_ipv6() || remote.is_ipv4())))
            {
                let network = if udp_only { "UDP " } else { "" };
                return Err(format!(
                    "{field} must not point to the local dns.bind {network}listener"
                ));
            }
        }
        Ok(())
    }

    /// Existing installations may read legacy DNS sections without a bootstrap.
    /// Enforce the requirement on writes, including imports and raw editor input.
    pub fn require_bootstrap(&self) -> Result<(), String> {
        if self.bootstrap.is_some() {
            return Ok(());
        }
        for link in &self.upstream {
            let Some((_, rest)) = link.split_once("://") else {
                continue;
            };
            let authority = rest
                .split('/')
                .next()
                .unwrap_or_default()
                .trim()
                .trim_end_matches(['\'', '"']);
            if authority.parse::<SocketAddr>().is_ok()
                || authority.parse::<IpAddr>().is_ok()
                || authority
                    .strip_prefix('[')
                    .and_then(|host| host.strip_suffix(']'))
                    .is_some_and(|host| host.parse::<IpAddr>().is_ok())
            {
                continue;
            }
            return Err(format!(
                "dns.bootstrap is required for DNS upstream {authority} (use IPv4:port or [IPv6]:port)"
            ));
        }
        Ok(())
    }

    pub fn section_bootstrap(section: &Section) -> Result<Option<SocketAddr>, String> {
        if section.name != "dns" {
            return Err("expected a dns section".into());
        }
        Ok(parse_dns::<BorrowedMode>(borrowed(section))?.bootstrap)
    }

    pub fn validate_section_for_save(section: &Section) -> Result<(), String> {
        if section.name != "dns" {
            return Err("expected a dns section".to_owned());
        }
        parse_dns::<BorrowedMode>(borrowed(section))?.require_bootstrap()
    }
}
