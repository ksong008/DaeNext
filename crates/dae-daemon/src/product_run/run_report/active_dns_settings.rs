use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;

use super::*;

const CONFIGURED_DNS_CHECK_DEFAULT_PORT: u16 = dae_dns::ACTIVE_DNS_DEFAULT_TARGET_PORT;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ConfiguredActiveDnsTarget {
    pub(super) target_ip: String,
    pub(super) target_port: u16,
}

pub(super) fn apply_configured_active_dns_target(
    options: &mut ProductionRuntimeOwnerOptions,
    config: &Path,
    resolve_domains: bool,
) -> Result<(), String> {
    if !options.active_dns_target_ip.trim().is_empty() {
        return Ok(());
    }
    match configured_active_dns_target_from_config(config, resolve_domains) {
        Ok(Some(target)) => {
            options.active_dns_target_ip = target.target_ip;
            options.active_dns_target_port = target.target_port;
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(err) if options.execute_active_dns || resolve_domains => Err(err),
        Err(_) => Ok(()),
    }
}

pub(super) fn configured_active_dns_target_from_config(
    config: &Path,
    resolve_domains: bool,
) -> Result<Option<ConfiguredActiveDnsTarget>, String> {
    let config = load_config_file(config)?;
    configured_active_dns_target_from_global(&config.global.udp_check_dns, resolve_domains)
}

pub(super) fn configured_active_dns_target_from_global(
    udp_check_dns: &[String],
    resolve_domains: bool,
) -> Result<Option<ConfiguredActiveDnsTarget>, String> {
    configured_active_dns_target_from_udp_check_dns(udp_check_dns, resolve_domains)
}

fn configured_active_dns_target_from_udp_check_dns(
    values: &[String],
    resolve_domains: bool,
) -> Result<Option<ConfiguredActiveDnsTarget>, String> {
    let entries = configured_active_dns_entries(values);
    let Some((first_index, raw)) = entries
        .iter()
        .enumerate()
        .find_map(|(index, value)| (!value.is_empty()).then_some((index, value.as_str())))
    else {
        return Ok(None);
    };
    let first = match parse_udp_check_entry(raw, CONFIGURED_DNS_CHECK_DEFAULT_PORT) {
        Some(UdpCheckEntry::Ip(addr)) => return Ok(Some(active_dns_target_from_addr(addr))),
        Some(UdpCheckEntry::Domain { host, port }) => (host, port),
        None => return Ok(None),
    };
    for explicit in entries.iter().skip(first_index + 1) {
        if let Some(UdpCheckEntry::Ip(addr)) = parse_udp_check_entry(explicit, first.1) {
            return Ok(Some(active_dns_target_from_addr(addr)));
        }
    }
    if !resolve_domains {
        return Ok(None);
    }
    resolve_domain_active_dns_target(&first.0, first.1).map(Some)
}

fn configured_active_dns_entries(values: &[String]) -> Vec<String> {
    values
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

enum UdpCheckEntry {
    Ip(SocketAddr),
    Domain { host: String, port: u16 },
}

fn parse_udp_check_entry(raw: &str, default_port: u16) -> Option<UdpCheckEntry> {
    let raw = raw.trim();
    if let Some(ip) = ip_literal(raw) {
        return Some(UdpCheckEntry::Ip(SocketAddr::new(ip, default_port)));
    }
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Some(UdpCheckEntry::Ip(addr));
    }
    let (host, port) = split_optional_host_port(raw, default_port)?;
    if let Some(ip) = ip_literal(host) {
        return Some(UdpCheckEntry::Ip(SocketAddr::new(ip, port)));
    }
    Some(UdpCheckEntry::Domain {
        host: host.to_owned(),
        port,
    })
}

fn active_dns_target_from_addr(addr: SocketAddr) -> ConfiguredActiveDnsTarget {
    ConfiguredActiveDnsTarget {
        target_ip: addr.ip().to_string(),
        target_port: addr.port(),
    }
}

fn resolve_domain_active_dns_target(
    host: &str,
    port: u16,
) -> Result<ConfiguredActiveDnsTarget, String> {
    let authority = format!("{host}:{port}");
    authority
        .to_socket_addrs()
        .map_err(|err| format!("resolve global.udp_check_dns {authority}: {err}"))?
        .next()
        .map(active_dns_target_from_addr)
        .ok_or_else(|| format!("resolve global.udp_check_dns {authority}: no IP address"))
}

fn split_optional_host_port(raw: &str, default_port: u16) -> Option<(&str, u16)> {
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, after_host) = rest.split_once(']')?;
        let port = match after_host.strip_prefix(':') {
            Some(port) => port.parse::<u16>().ok()?,
            None if after_host.is_empty() => default_port,
            None => return None,
        };
        return Some((host, port));
    }
    if raw.matches(':').count() > 1 {
        return None;
    }
    match raw.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => Some((host, port.parse::<u16>().ok()?)),
        Some(_) => None,
        None if !raw.is_empty() => Some((raw, default_port)),
        None => None,
    }
}

fn ip_literal(raw: &str) -> Option<IpAddr> {
    raw.trim().parse::<IpAddr>().ok()
}

#[cfg(test)]
#[path = "../../../tests/unit/product_run/run_report/active_dns_settings/tests.rs"]
mod tests;
