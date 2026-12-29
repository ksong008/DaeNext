//! ECS is an attribute of each actual upstream attempt. Never carry a patched
//! packet from one group member, redirect or address family into the next.
use super::transport::route::ResidentDnsUpstreamRoutedTarget as Target;
use super::*;
use config::ecs::{Mode, Prefix, Settings};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

mod diagnostics;
mod probe;
use diagnostics::Events;

const PARTITION: u32 = 1 << 31;
pub(super) fn managed(id: u32) -> bool {
    id & PARTITION != 0
}

type PartitionKey = Vec<(u8, Option<Prefix>)>;

#[derive(Debug)]
pub(super) struct Policy {
    pub(super) settings: Settings,
    probes: probe::Registry,
    // IDs are local to a DNS generation and never recycled. Using the existing
    // base namespace also isolates negative answers, aliases and route owners.
    partitions: Mutex<BTreeMap<PartitionKey, u32>>,
    redirects: bool,
    events: Events,
}

struct Pinned {
    addresses: Arc<[SocketAddr]>,
    targets: Vec<Target>,
    failures: Vec<String>,
    proto: L4Proto,
}

pub(super) struct Session {
    policy: Arc<Policy>,
    forwarders: Arc<ResidentDnsForwarderCache>,
    pins: BTreeMap<u8, Pinned>,
    expected: BTreeMap<u8, Option<Prefix>>,
    changed: AtomicBool,
    retried: AtomicBool,
    sequence: u64,
}

tokio::task_local! { pub(super) static ACTIVE: Session; }

impl Policy {
    pub(super) fn compile(config: &Config) -> Result<Option<Arc<Self>>, String> {
        if config.dns.ecs.is_empty() {
            return Ok(None);
        }
        let settings = Settings::parse(&config.dns)?;
        if !settings.enabled {
            return Ok(None);
        }
        let probes = probe::Registry::new(config, &settings)?;
        let response = &config.dns.routing.response;
        let terminal = |name: &str| matches!(name, "accept" | "reject");
        let fallback = routing::dynamic_to_optional_single_function(&response.fallback)?;
        let redirects = response
            .rules
            .iter()
            .map(|rule| &rule.outbound)
            .chain(fallback.iter())
            .any(|f| !terminal(&f.name));
        Ok(Some(Arc::new(Self {
            settings,
            probes,
            partitions: Mutex::default(),
            redirects,
            events: Events::default(),
        })))
    }

    pub(super) fn shutdown(&self) {
        self.probes.shutdown();
    }

    fn partition(&self, values: &BTreeMap<u8, Option<Prefix>>) -> Option<u32> {
        let mut map = self.partitions.lock().ok()?;
        let key = values.iter().map(|(k, v)| (*k, *v)).collect::<Vec<_>>();
        if let Some(id) = map.get(&key) {
            return Some(*id);
        }
        if map.len() >= 4096 {
            return None;
        }
        let id = PARTITION + 1 + map.len() as u32;
        map.insert(key, id);
        Some(id)
    }

    pub(super) fn prepare(
        self: &Arc<Self>,
        plan: &ResidentDnsPlan,
        action: &ResidentDnsRequestAction,
        request: &DnsPacketView<'_>,
        key: &mut ResidentDnsResponseCacheKey,
    ) -> Option<Session> {
        let members = match action {
            ResidentDnsRequestAction::Upstream(u) => std::slice::from_ref(u),
            ResidentDnsRequestAction::Group(g) => &g.members,
            _ => return None,
        };
        if !self.redirects
            && members
                .iter()
                .all(|u| matches!(self.settings.for_tag(&u.tag), Mode::Off))
        {
            return None;
        }
        // Nonempty client options (including client ECS) stay opaque and unshared.
        dns::DnsRequestReuse::from_request(request)?;
        let mut session = Session {
            policy: Arc::clone(self),
            forwarders: Arc::clone(&plan.forwarders),
            pins: BTreeMap::new(),
            expected: BTreeMap::new(),
            changed: AtomicBool::new(false),
            retried: AtomicBool::new(false),
            sequence: self.probes.next_sequence(),
        };
        let mut stable = !self.redirects;
        for u in members {
            if !stable {
                break;
            }
            match session.prepare_member(plan, u) {
                Some(value) => {
                    session.expected.insert(u.index, value);
                }
                None => stable = false,
            }
        }
        if let Some(id) = stable.then(|| self.partition(&session.expected)).flatten() {
            key.base.view_id = id;
        } else {
            // Unknown/mixed candidate prefixes: do not guess a shared result.
            key.base.view_id = PARTITION;
            key.bypass_reuse();
            session.expected.clear();
        }
        Some(session)
    }
}

fn tcp_only(s: ResidentDnsUpstreamScheme) -> bool {
    matches!(
        s,
        ResidentDnsUpstreamScheme::Tls
            | ResidentDnsUpstreamScheme::Https
            | ResidentDnsUpstreamScheme::Tcp
    )
}

impl Session {
    fn prefix(&self, u: &ResidentDnsUpstream, t: &Target) -> Option<Prefix> {
        match self.policy.settings.for_tag(&u.tag) {
            Mode::Off => None,
            Mode::Manual { v4, v6 } => {
                if t.target.is_ipv4() {
                    *v4
                } else {
                    *v6
                }
            }
            Mode::Auto if tcp_only(u.scheme) => self.policy.probes.lookup(
                t,
                &self.forwarders,
                u,
                self.sequence,
                &self.policy.events,
            ),
            Mode::Auto => None,
        }
    }

    fn prepare_member(
        &mut self,
        plan: &ResidentDnsPlan,
        u: &ResidentDnsUpstream,
    ) -> Option<Option<Prefix>> {
        let mode = self.policy.settings.for_tag(&u.tag);
        if matches!(mode, Mode::Off) || matches!(mode, Mode::Auto) && !tcp_only(u.scheme) {
            return Some(None);
        }
        let addrs: Arc<[SocketAddr]> = match u.target.literal_addr {
            Some(a) => Arc::from([a]),
            None => u.target.resolved_addrs.fresh_addresses()?,
        };
        // No bootstrap or network waits on the cache lookup path.
        if let Mode::Manual { v4, v6 } = mode {
            let first = addrs.first()?.is_ipv4();
            return addrs
                .iter()
                .all(|a| a.is_ipv4() == first)
                .then_some(if first { *v4 } else { *v6 });
        }
        let proto = L4Proto::Tcp;
        let (targets, failures) =
            transport::route::select_dns_upstream_targets(plan, u, &addrs, proto).ok()?;
        let mut prefixes = targets.iter().map(|t| self.prefix(u, t));
        let value = prefixes.next()?;
        let consistent = prefixes.by_ref().fold(true, |ok, p| ok && p == value);
        self.pins.insert(
            u.index,
            Pinned {
                addresses: addrs,
                targets,
                failures,
                proto,
            },
        );
        consistent.then_some(value)
    }
}

pub(super) fn pinned(
    index: u8,
    addrs: &[SocketAddr],
    proto: L4Proto,
) -> Option<(Vec<Target>, Vec<String>)> {
    ACTIVE
        .try_with(|s| {
            let pin = s.pins.get(&index)?;
            (pin.proto == proto && pin.addresses.as_ref() == addrs)
                .then(|| (pin.targets.clone(), pin.failures.clone()))
        })
        .ok()
        .flatten()
}

// A fallback still belongs to all waiters of this exact request. Only the
// longer-lived subnet answer is ineligible for publication.
pub(super) fn cacheable() -> bool {
    ACTIVE
        .try_with(|s| !s.changed.load(Ordering::Acquire) && !s.retried.load(Ordering::Acquire))
        .unwrap_or(true)
}
pub(super) fn publishable() -> bool {
    ACTIVE
        .try_with(|s| !s.changed.load(Ordering::Acquire))
        .unwrap_or(true)
}

tokio::task_local! {
    static WITHOUT_SUBNET: ();
    static INJECTION: std::cell::Cell<Option<(u8, Option<u8>)>>;
}

// Only the selected reply can trigger fallback. Do not reinterpret a client
// option, a fixed view or a plain FORMERR as rejection of our own option.
pub(super) async fn exchange(
    u: &ResidentDnsUpstream,
    wire: &[u8],
    plan: &ResidentDnsPlan,
    ctx: ProxyDnsRequestContext,
) -> Result<(Vec<u8>, bool), ResidentDnsTransportError> {
    let send = || forward_dns_to_upstream_async(u, wire, plan, &plan.forwarders, ctx);
    if ACTIVE.try_with(|_| ()).is_err() {
        return send().await.map(|wire| (wire, true));
    }
    let (reply, injected) = INJECTION
        .scope(std::cell::Cell::new(None), async {
            let result = send().await;
            (result, INJECTION.with(|state| state.get()))
        })
        .await;
    let response = reply?;
    let Some((source, scope)) = injected else {
        return Ok((response, true));
    };
    let reusable = scope.is_none_or(|bits| bits <= source);
    if !reusable {
        let _ = ACTIVE.try_with(|s| {
            s.policy.events.emit(|| {
                serde_json::json!({
                    "event":"dns_ecs", "upstream":u.tag,
                    "query_id":u16::from_be_bytes([wire[0],wire[1]]),
                    "ecs_action":"skip_scope_cache", "source_bits":source, "scope_bits":scope
                })
            });
        });
    }
    let refusal = match response[3] & 15 {
        1 => "FORMERR",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => return Ok((response, reusable)),
    };
    if response[2] & 2 == 0 {
        validate_dns_response_for_request(
            &DnsPacketView::parse(wire)
                .map_err(|e| ResidentDnsTransportError::protocol(e.to_string()))?,
            &response,
            false,
        )
        .map_err(ResidentDnsTransportError::protocol)?;
        // A single logical query can have several candidates and redirects.
        // Spend at most one extra upstream exchange across all of them.
        if !ACTIVE
            .try_with(|s| !s.retried.swap(true, Ordering::AcqRel))
            .unwrap_or(false)
        {
            return Ok((response, reusable));
        }
        let _ = ACTIVE.try_with(|s| {
            s.policy.events.emit(|| {
                serde_json::json!({
                    "event": "dns_ecs", "upstream": u.tag,
                    "query_id": u16::from_be_bytes([wire[0],wire[1]]),
                    "ecs_action": "retry_without_ecs",
                    "rejected_rcode": refusal
                })
            });
        });
        plan.cache.record_upstream_exchange();
        // Keep the original deadline, route pins and exchange budget. One
        // extra exchange only; never recurse on the result of this attempt.
        return WITHOUT_SUBNET
            .scope((), send())
            .await
            .map(|wire| (wire, false));
    }
    Ok((response, reusable))
}

pub(super) struct Outgoing<'a> {
    original: &'a [u8],
    injected: Option<(IpPrefix, Vec<u8>)>,
}
pub(super) fn outgoing<'a>(
    u: &ResidentDnsUpstream,
    t: &Target,
    wire: &'a [u8],
) -> Result<Outgoing<'a>, ResidentDnsTransportError> {
    let value = ACTIVE
        .try_with(|s| {
            if WITHOUT_SUBNET.try_with(|_| ()).is_ok() {
                s.report(u, Some(t), None, wire, "fallback");
                return None;
            }
            let mut current = s.prefix(u, t);
            if let Some(expected) = s.expected.get(&u.index)
                && *expected != current
            {
                // A background probe may complete between cache lookup and
                // dispatch. The in-flight plain lookup stays plain.
                if expected.is_none() {
                    current = None;
                } else {
                    s.changed.store(true, Ordering::Release);
                }
            }
            s.report(u, Some(t), current, wire, "miss");
            current
        })
        .ok()
        .flatten();
    let injected = if let Some(Prefix(ip, bits)) = value {
        let prefix = IpPrefix::new(ip, bits)
            .map_err(|e| ResidentDnsTransportError::protocol(e.to_string()))?;
        let request = DnsPacketView::parse(wire)
            .map_err(|e| ResidentDnsTransportError::protocol(e.to_string()))?;
        let bytes = crate::edns::ecs_query(&request, &prefix)
            .map_err(ResidentDnsTransportError::protocol)?;
        Some((prefix, bytes))
    } else {
        None
    };
    Ok(Outgoing {
        original: wire,
        injected,
    })
}
impl Outgoing<'_> {
    pub(super) fn payload(&self) -> &[u8] {
        self.injected
            .as_ref()
            .map_or(self.original, |(_, bytes)| bytes)
    }
    pub(super) fn finish(
        self,
        result: Result<Vec<u8>, ResidentDnsTransportError>,
    ) -> Result<Vec<u8>, ResidentDnsTransportError> {
        let mut response = result?;
        if let Some((prefix, _)) = self.injected {
            let request = DnsPacketView::parse(self.original)
                .map_err(|e| ResidentDnsTransportError::protocol(e.to_string()))?;
            let scope = crate::edns::finish_ecs(&request, &mut response, &prefix)
                .map_err(ResidentDnsTransportError::protocol)?;
            let _ = INJECTION.try_with(|state| state.set(Some((prefix.bits(), scope))));
        } else {
            let _ = INJECTION.try_with(|state| state.set(None));
        }
        Ok(response)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/ecs.rs"]
mod tests;
