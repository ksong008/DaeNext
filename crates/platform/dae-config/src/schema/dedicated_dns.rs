use super::parse_dns_address;
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
};

/// Persist only the endpoint. Bind a hostname to the selected DNS section
/// when making a download snapshot or a node execution key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DedicatedDns {
    endpoint: Arc<str>,
    hostname: bool,
    bootstrap: Option<SocketAddr>,
}

impl fmt::Display for DedicatedDns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.endpoint)
    }
}

impl FromStr for DedicatedDns {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, String> {
        let raw = input.trim();
        if let Ok(addr) = parse_dns_address(raw) {
            return Ok(Self {
                endpoint: addr.to_string().into(),
                hostname: false,
                bootstrap: None,
            });
        }
        if raw.len() > 2048
            || raw.is_empty()
            || !raw.bytes().all(|b| b.is_ascii_graphic())
            || raw.contains(['\'', '"', '\\', '#', '|', '`', '{', '}'])
        {
            return Err("invalid DNS endpoint".into());
        }
        let (scheme, rest) = raw.split_once("://").unwrap_or(("udp", raw));
        let scheme = match scheme {
            "dot" => "tls",
            "doq" => "quic",
            "doh" => "https",
            "http3" => "h3",
            "udp+tcp" => "tcp+udp",
            "udp" | "tcp" | "tcp+udp" | "https" | "tls" | "quic" | "h3" => scheme,
            _ => return Err("unsupported DNS protocol".into()),
        };
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if !path.is_empty() && !matches!(scheme, "https" | "h3") {
            return Err("only HTTPS and HTTP/3 DNS accept a path".into());
        }
        let (host, port) = if let Some(ip) = authority.strip_prefix('[') {
            let (ip, tail) = ip.split_once(']').ok_or("missing IPv6 closing bracket")?;
            ip.parse::<std::net::Ipv6Addr>()
                .map_err(|_| "invalid IPv6 address")?;
            (
                ip,
                if tail.is_empty() {
                    None
                } else {
                    Some(tail.strip_prefix(':').ok_or("invalid IPv6 port")?)
                },
            )
        } else {
            authority
                .split_once(':')
                .map_or((authority, None), |(h, p)| (h, Some(p)))
        };
        if !raw.contains("://") && port.is_none() {
            return Err("DNS address requires a port or a protocol".into());
        }
        if let Some(p) = port
            && (!p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().unwrap_or_default() == 0)
        {
            return Err("DNS port must be in 1..65535".into());
        }
        let hostname = match host.parse::<IpAddr>() {
            Ok(ip) => {
                parse_dns_address(&SocketAddr::new(ip, 53).to_string())?;
                false
            }
            Err(_) => {
                let name = host.strip_suffix('.').unwrap_or(host);
                if name.len() > 253
                    || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                    || name.split('.').any(|label| {
                        label.is_empty()
                            || label.len() > 63
                            || label.starts_with('-')
                            || label.ends_with('-')
                            || !label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    return Err("invalid DNS server name".into());
                }
                true
            }
        };
        Ok(Self {
            endpoint: format!("{scheme}://{}{path}", authority.to_ascii_lowercase()).into(),
            hostname,
            bootstrap: None,
        })
    }
}

impl DedicatedDns {
    pub fn needs_bootstrap(&self) -> bool {
        self.hostname
    }
    pub fn bootstrap(&self) -> Option<SocketAddr> {
        self.bootstrap
    }
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
    pub fn bind(mut self, bootstrap: Option<SocketAddr>) -> Result<Self, String> {
        if self.hostname {
            self.bootstrap = Some(
                bootstrap.ok_or("dns.bootstrap is required for a subscription DNS server name")?,
            );
        }
        Ok(self)
    }

    /// Internal only. Include the bootstrap in cache, pool and probe identities.
    pub fn execution_key(&self) -> String {
        match self.bootstrap {
            Some(addr) => format!("{addr}|{}", self.endpoint),
            None => self.endpoint.to_string(),
        }
    }
    pub fn from_execution_key(key: &str) -> Result<Self, String> {
        let (bootstrap, raw) = match key.split_once('|') {
            Some((ip, raw)) => (Some(parse_dns_address(ip)?), raw),
            None => (None, key),
        };
        raw.parse::<Self>()?.bind(bootstrap)
    }
}
