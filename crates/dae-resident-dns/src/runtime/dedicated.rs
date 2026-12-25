//! Subscription queries use an isolated direct upstream, never the business
//! routing rules (whose proxy could itself need this node lookup).
use super::*;
use dae_config::schema::DedicatedDns;
use dae_resident_plan::RESIDENT_CONTROL_PLANE_SO_MARK;
use dae_resident_transport::ResolvedHostAddrs;
use std::time::Duration;

const MAX_TTL: Duration = Duration::from_secs(300);

pub async fn resolve_dedicated_host(
    dns: &DedicatedDns,
    host: &str,
    port: u16,
    quic: Arc<dyn crate::ResidentDnsQuicEndpointTransport>,
) -> Result<ResolvedHostAddrs, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ResolvedHostAddrs {
            addrs: vec![SocketAddr::new(ip, port)],
            valid_for: MAX_TTL,
        });
    }
    if let Ok(addr) = dns.endpoint().parse::<SocketAddr>() {
        return dae_resident_transport::resolve_host_addrs_with_bootstrap_dns_ttl(
            host,
            port,
            addr,
            RESIDENT_CONTROL_PLANE_SO_MARK,
            "subscription DNS",
            MAX_TTL,
        )
        .await;
    }
    let bootstrap = if dns.needs_bootstrap() {
        dns.bootstrap()
            .ok_or("dns.bootstrap is required for a subscription DNS server name")?
    } else {
        // IP literals never enter address resolution.
        SocketAddr::from(([0; 4], 0))
    };
    let upstream = routing::parse_dns_upstream_with_refresh_interval(
        0,
        "subscription",
        dns.endpoint(),
        bootstrap,
        RESIDENT_CONTROL_PLANE_SO_MARK,
        MAX_TTL,
    )?;
    let mut plan = ResidentDnsPlan::asis(RESIDENT_CONTROL_PLANE_SO_MARK);
    Arc::get_mut(&mut plan.forwarders)
        .ok_or("dedicated resolver already shared")?
        .quic_endpoint_transport = quic;
    plan.request_default_action = ResidentDnsRequestAction::Upstream(upstream);
    let (a, aaaa) = tokio::join!(
        lookup(&plan, host, port, DNS_QTYPE_A),
        lookup(&plan, host, port, DNS_QTYPE_AAAA)
    );
    plan.shutdown_forwarders(time::Instant::now() + Duration::from_millis(100))
        .await;
    let mut answer = ResolvedHostAddrs {
        addrs: vec![],
        valid_for: MAX_TTL,
    };
    let mut errors = vec![];
    for part in [a, aaaa] {
        match part {
            Ok(part) => {
                answer.addrs.extend(part.addrs);
                answer.valid_for = answer.valid_for.min(part.valid_for);
            }
            Err(e) => errors.push(e),
        }
    }
    if answer.addrs.is_empty() {
        return Err(format!(
            "dedicated DNS returned no address for {host} ({})",
            errors.join(", ")
        ));
    }
    Ok(answer)
}

async fn lookup(
    plan: &ResidentDnsPlan,
    host: &str,
    port: u16,
    qtype: u16,
) -> Result<ResolvedHostAddrs, String> {
    let query = build_dns_query_packet(0, host, qtype)?;
    // The transport allocates its own wire ID. There is no intercepted destination.
    let result =
        handle_resident_dns_local_trace_async(plan, SocketAddr::from(([0; 4], 0)), &query).await?;
    let packet = DnsPacketView::parse(&result.response).map_err(|e| e.to_string())?;
    if dns_response_rcode(&result.response) != Some(0) || result.response[2] & 2 != 0 {
        return Err("unsuccessful or truncated DNS answer".into());
    }
    let mut answer = ResolvedHostAddrs {
        addrs: vec![],
        valid_for: MAX_TTL,
    };
    let aliases = dae_dns::hot_path::uncached_alias_path(&result.response, host)
        .map_err(|e| e.to_string())?;
    let owner = aliases
        .as_deref()
        .and_then(|path| path.last())
        .map_or(host, String::as_str);
    for rr in packet.answers() {
        let rr = rr.map_err(|e| e.to_string())?;
        answer.valid_for = answer.valid_for.min(Duration::from_secs(rr.ttl().into()));
        if rr.qtype() == qtype
            && rr
                .name()
                .canonical_eq_ignore_ascii_case(owner)
                .map_err(|e| e.to_string())?
            && let Some(ip) = rr.ip()
            && !ip.is_unspecified()
        {
            let addr = SocketAddr::new(ip, port);
            if !answer.addrs.contains(&addr) {
                answer.addrs.push(addr)
            }
        }
    }
    Ok(answer)
}
