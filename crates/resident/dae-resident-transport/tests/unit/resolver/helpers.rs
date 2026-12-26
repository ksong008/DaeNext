use super::*;

pub(crate) async fn resolve_host_with_configured_fallback_dns(
    host: &str,
    port: u16,
    fallback_resolver: SocketAddr,
    mark: u32,
    context: &str,
) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    let authority = authority_from_host_port(host, port);
    match resolve_host_with_system_dns(&authority).await {
        Ok(addr) => Ok(addr),
        Err(system_err) => {
            let fallback = resolve_host_with_fallback_dns(host, port, fallback_resolver, mark, context)
                .await
                .map_err(|fallback_err| {
                    format!(
                        "{context} {authority}: system resolver failed ({system_err}); fallback resolver failed ({fallback_err})"
                    )
                })?;
            Ok(fallback)
        }
    }
}

pub(super) async fn resolve_host_with_system_dns(authority: &str) -> Result<SocketAddr, String> {
    let addrs = resolve_host_addrs_with_system_dns(authority).await?;
    select_first_socket_addr(addrs).ok_or_else(|| format!("resolve {authority}: no IP address"))
}

pub(crate) fn select_first_socket_addr(
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> Option<SocketAddr> {
    addrs.into_iter().next()
}

pub(super) async fn resolve_host_with_fallback_dns(
    host: &str,
    port: u16,
    fallback_resolver: SocketAddr,
    mark: u32,
    context: &str,
) -> Result<SocketAddr, String> {
    let mut failures = Vec::new();
    for qtype in [DNS_QTYPE_A, DNS_QTYPE_AAAA] {
        match resolve_host_qtype_with_fallback_dns(host, fallback_resolver, mark, qtype).await {
            Ok(answers) if !answers.ips.is_empty() => {
                return Ok(SocketAddr::new(answers.ips[0], port));
            }
            Ok(_) => {}
            Err(err) => failures.push(err),
        }
    }

    let mut message = format!(
        "{context} {host}:{port} using fallback resolver {fallback_resolver} returned no IP address"
    );
    if !failures.is_empty() {
        message.push_str(": ");
        message.push_str(&failures.join("; "));
    }
    Err(message)
}
