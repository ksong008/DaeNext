//! Only proxy server addresses use this cache. Direct destinations and
//! probe sites retain their own resolver policies.
use super::{
    ResolvedHostAddrs, resolve_host_addrs_with_bootstrap_dns_ttl, resolve_socket_addr_candidates,
};
use dae_resident_model::NodeDns;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 1024;
const MAX_TTL: Duration = Duration::from_secs(300);
type Key = (NodeDns, String);
type Entry = tokio::sync::Mutex<Option<(Instant, ResolvedHostAddrs)>>;
static CACHE: LazyLock<Mutex<HashMap<Key, Arc<Entry>>>> = LazyLock::new(Default::default);

fn cache_slot(key: Key) -> Arc<Entry> {
    let mut entries = CACHE.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(slot) = entries.get(&key) {
        return Arc::clone(slot);
    }
    if entries.len() >= MAX_ENTRIES {
        // Never evict a lookup with callers in flight. Bypass the cache
        // if every slot is busy, keeping the table strictly bounded.
        let Some(victim) = entries
            .iter()
            .find(|(_, v)| Arc::strong_count(v) == 1)
            .map(|(k, _)| k.clone())
        else {
            return Arc::default();
        };
        entries.remove(&victim);
    }
    entries.entry(key).or_default().clone()
}

pub async fn resolve_node_candidates(
    authority: &str,
    dns: Option<NodeDns>,
    timeout: Duration,
    context: &str,
) -> Result<Vec<SocketAddr>, String> {
    let Some(dns) = dns else {
        return resolve_socket_addr_candidates(authority, timeout, context)
            .await
            .map_err(|e| e.to_string());
    };
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| format!("{context}: missing port"))?;
    let port = port
        .parse()
        .map_err(|_| format!("{context}: invalid port"))?;
    let host = host.trim_matches(['[', ']']);
    if let Ok(ip) = host.parse() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let slot = cache_slot((dns.clone(), authority.to_ascii_lowercase()));
    tokio::time::timeout(timeout, async {
        let mut cached = slot.lock().await;
        if let Some((expiry, answer)) = &*cached
            && Instant::now() < *expiry
        {
            return Ok(answer.addrs.clone());
        }
        *cached = None;
        let answer = match &dns {
            NodeDns::Udp(addr) => {
                resolve_host_addrs_with_bootstrap_dns_ttl(
                    host,
                    port,
                    *addr,
                    dae_resident_model::RESIDENT_CONTROL_PLANE_SO_MARK,
                    "node_dns",
                    MAX_TTL,
                )
                .await?
            }
            NodeDns::Upstream(resolver) => resolver
                .resolve(host, port)
                .await
                .map_err(|e| format!("node_dns: {e}"))?,
        };
        let addresses = answer.addrs.clone();
        if !answer.valid_for.is_zero() {
            *cached = Some((Instant::now() + answer.valid_for, answer));
        }
        Ok(addresses)
    })
    .await
    .map_err(|_| format!("{context}: node_dns timed out"))?
}
