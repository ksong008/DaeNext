use ::config::schema::DedicatedDns;
use adapters::{NodeDns, NodeLookup, NodeResolver};

use super::control_transport_owners::{ControlTransportOwnerRequirements, ControlTransportOwners};
use super::tcp::fetch_resident_proxy_http_response_async;
use super::*;
use std::net::SocketAddr;

#[cfg(test)]
#[path = "../tests/unit/subscription_fetch.rs"]
mod tests;

pub async fn fetch_http_url_via_default_proxy_async<C>(
    config: &Config,
    url: &url::Url,
    tls: bool,
    request: &[u8],
    response_limit: usize,
    cancellation: C,
) -> Result<Vec<u8>, String>
where
    C: std::future::Future<Output = ()> + Send,
{
    fetch_http_url_via_default_proxy_with_dns_async(
        config,
        url,
        tls,
        None,
        request,
        response_limit,
        cancellation,
    )
    .await
}

struct SubscriptionNodeResolver {
    key: String,
    dns: DedicatedDns,
}

impl NodeResolver for SubscriptionNodeResolver {
    fn key(&self) -> &str {
        &self.key
    }
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> NodeLookup<'a> {
        Box::pin(resolver::resolve_dedicated_host(
            &self.dns,
            host,
            port,
            std::sync::Arc::new(crate::transport::quic_endpoint::ResidentDnsQuicEndpointPolicy),
        ))
    }
}

pub(crate) fn node_resolver(key: &str) -> Result<NodeDns, String> {
    let dns = DedicatedDns::from_execution_key(key)?;
    if let Ok(addr) = dns.endpoint().parse() {
        return Ok(NodeDns::Udp(addr));
    }
    Ok(NodeDns::Upstream(std::sync::Arc::new(
        SubscriptionNodeResolver {
            key: dns.execution_key(),
            dns,
        },
    )))
}

pub async fn resolve_subscription_host(
    host: &str,
    port: u16,
    dns: DedicatedDns,
) -> Result<Vec<SocketAddr>, String> {
    resolver::resolve_dedicated_host(
        &dns,
        host,
        port,
        std::sync::Arc::new(crate::transport::quic_endpoint::ResidentDnsQuicEndpointPolicy),
    )
    .await
    .map(|answer| answer.addrs)
}

pub async fn fetch_http_url_via_default_proxy_with_dns_async<C>(
    config: &Config,
    url: &url::Url,
    tls: bool,
    fetch_dns: Option<DedicatedDns>,
    request: &[u8],
    response_limit: impl Into<super::tcp::HttpResponseLimit>,
    cancellation: C,
) -> Result<Vec<u8>, String>
where
    C: std::future::Future<Output = ()> + Send,
{
    let response_limit = response_limit.into();
    let host = url
        .host_str()
        .ok_or_else(|| "subscription proxy fetch missing host".to_owned())?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "subscription proxy fetch missing port".to_owned())?;
    tokio::pin!(cancellation);
    let host = host.trim_matches(['[', ']']);
    let mut addresses = if let Some(dns) = fetch_dns {
        let resolved = tokio::select! {
            biased;
            _ = &mut cancellation => return Err("subscription proxy fetch cancelled".to_owned()),
            result = resolve_subscription_host(host, port, dns) => result?,
        };
        if resolved.is_empty() {
            return Err("subscription fetch_dns returned no address".into());
        }
        resolved
    } else {
        Vec::new()
    }
    .into_iter();
    let mut target = match addresses.next() {
        Some(addr) => addr.to_string(),
        None => format_subscription_target(host, port),
    };
    let plan = build_resident_dataplane_plan(config)?;
    let mut proxy = plan
        .default_proxy_binding()
        .ok_or_else(|| "subscription proxy fetch has no default proxy node".to_owned())?;
    proxy.bind_control_plane();
    proxy.apply_control_socket_mark(plan::RESIDENT_CONTROL_PLANE_SO_MARK);
    let proxy = proxy.without_persistent_xhttp_reuse();
    let requirements = ControlTransportOwnerRequirements::from_binding(&proxy);
    let resources = ResidentRuntimeResourceConfig::from_config(config);
    let runtime = tokio::runtime::Handle::current();
    let owner_admission = tokio::select! {
        _ = &mut cancellation => return Err("subscription proxy fetch cancelled".to_owned()),
        admission = ControlTransportOwners::admit(
            0,
            requirements,
        ) => admission.map_err(|error| error.to_string())?,
    };
    let mut owners = ControlTransportOwners::start_admitted(
        &runtime,
        0,
        resources.tcp_runtime_workers.value(),
        requirements,
        owner_admission,
    )
    .await
    .map_err(|error| error.to_string())?;
    let registries = owners.registries();

    // Keep the original host for TLS and HTTP. Stop on any HTTP response,
    // including redirects. Never replay a non-idempotent request.
    let timeout = response_limit.timeout.unwrap_or(Duration::from_secs(20));
    let fetch = async |binding, target: &str| {
        fetch_resident_proxy_http_response_async(
            binding,
            tls,
            target,
            host,
            request,
            response_limit,
            timeout,
            registries.hysteria2(),
            registries.tuic(),
            registries.juicity(),
            registries.anytls(),
        )
        .await
    };
    let response = tokio::select! {
        biased;
        _ = &mut cancellation => Err("subscription proxy fetch cancelled".to_owned()),
        response = async {
            let count = addresses.len() + 1;
            let can_retry = request.starts_with(b"GET ") || request.starts_with(b"HEAD ");
            if count == 1 || !can_retry {
                return fetch(proxy, &target).await;
            }
            // Share a single deadline. An unresponsive first address must
            // leave time for the rest; fast failures donate their unused time.
            let deadline = tokio::time::Instant::now() + timeout;
            for (i, next) in addresses.enumerate() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let budget = remaining / (count - i) as u32;
                if let Ok(Ok(response)) = tokio::time::timeout(budget, fetch(proxy.clone(), &target)).await {
                    return Ok(response);
                }
                target = next.to_string();
            }
            tokio::time::timeout_at(deadline, fetch(proxy, &target))
                .await
                .map_err(|_| "subscription proxy fetch timeout".to_owned())?
        } => response,
    };
    let shutdown = owners.shutdown().await;
    if !shutdown.is_clean() {
        return Err(format!(
            "control transport owner cleanup degraded: joined={}, cancelled={}, panicked={}, forced={}",
            shutdown.joined, shutdown.cancelled, shutdown.panicked, shutdown.forced,
        ));
    }
    response
}

fn format_subscription_target(host: &str, port: u16) -> String {
    if host.starts_with('[') || !host.contains(':') {
        format!("{host}:{port}")
    } else {
        format!("[{host}]:{port}")
    }
}
