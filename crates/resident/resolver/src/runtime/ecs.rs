//! ECS is an attribute of each actual upstream attempt. Never carry a patched
//! packet from one group member, redirect or address family into the next.
use super::transport::route::ResidentDnsUpstreamRoutedTarget as Target;
use super::*;
use config::ecs::{Mode, Prefix, Settings};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

mod cooldown;
mod diagnostics;
mod policies;
mod probe;
mod snapshot;
mod tags;
use diagnostics::Events;
pub(super) use policies::unwrap_routes;

const PARTITION: u32 = 1 << 31;
pub(super) fn managed(id: u32) -> bool {
    id & PARTITION != 0
}

type PartitionKey = Vec<(u8, Option<Prefix>)>;

#[derive(Debug)]
pub(super) struct Policy {
    pub(super) settings: Settings,
    probes: probe::Registry,
    cooldown: cooldown::Registry,
    policies: policies::Policies,
    partitions: Mutex<tags::Handles>,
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
    rule: usize,
    router: Option<Arc<ResidentDnsUpstreamRouter>>,
    mark: u32,
    started: Instant,
    forwarders: Arc<ResidentDnsForwarderCache>,
    pins: BTreeMap<u8, Pinned>,
    expected: smallvec::SmallVec<[(u8, Option<Prefix>); 1]>,
    changed: AtomicBool,
    retried: AtomicBool,
    downgraded: AtomicBool,
    sequence: u64,
    client_limit: Option<(bool, u8)>,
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
        let policies = policies::Policies::compile(config, &settings)?;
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
            policies,
            probes,
            cooldown: cooldown::Registry::default(),
            partitions: Mutex::default(),
            redirects,
            events: Events::default(),
        })))
    }

    pub(super) fn shutdown(&self) {
        self.probes.shutdown();
    }

    fn partition(&self, values: &[(u8, Option<Prefix>)]) -> Option<u64> {
        let first = values.first()?.1;
        if values.iter().all(|v| v.1 == first)
            && let Some(tag) = tags::encode(first)
        {
            return Some(tag);
        }
        self.partitions.lock().ok()?.intern(values.to_vec())
    }

    pub(super) fn prepare(
        self: &Arc<Self>,
        plan: &ResidentDnsPlan,
        action: &ResidentDnsRequestAction,
        started: Instant,
        key: &mut ResidentDnsResponseCacheKey,
        stripped: Option<&crate::edns::StrippedSubnet>,
        rule: usize,
    ) -> Option<Session> {
        let members = match action {
            ResidentDnsRequestAction::Upstream(u) => std::slice::from_ref(u),
            ResidentDnsRequestAction::Group(g) => &g.members,
            _ => return None,
        };
        if !self.redirects
            && members.iter().all(|u| {
                matches!(self.policies.get(rule, u).mode, Mode::Off)
                    && !self.policies.override_at(rule)
            })
        {
            return None;
        }
        // Nonempty client options (including client ECS) stay opaque and unshared.
        if !key.reusable() {
            return None;
        }
        let mut session = Session {
            policy: Arc::clone(self),
            rule,
            router: plan.upstream_router.clone(),
            mark: plan.mark,
            started,
            forwarders: Arc::clone(&plan.forwarders),
            pins: BTreeMap::new(),
            expected: Default::default(),
            changed: AtomicBool::new(false),
            retried: AtomicBool::new(false),
            downgraded: AtomicBool::new(false),
            sequence: self.probes.next_sequence(),
            client_limit: stripped.map(|c| (c.v6, c.bits)),
        };
        let mut stable = !self.redirects;
        for u in members {
            if !stable {
                break;
            }
            match session.prepare_member(plan, u) {
                Some(value) => {
                    let value = value.filter(|p| {
                        !self.cooldown.active(u.index)
                            || !matches!(
                                self.cooldown.check(u.index, *p, &key.base, started, false),
                                cooldown::Decision::Plain
                            )
                    });
                    session.expected.push((u.index, value));
                }
                None => stable = false,
            }
        }
        if let Some(id) = stable.then(|| self.partition(&session.expected)).flatten() {
            key.base.ecs_tag = id;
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
    fn expected(&self, index: u8) -> Option<&Option<Prefix>> {
        self.expected.iter().find(|m| m.0 == index).map(|m| &m.1)
    }

    fn limit(&self, prefix: Option<Prefix>) -> Option<Prefix> {
        let Some((v6, bits)) = self.client_limit else {
            return prefix;
        };
        let Prefix(ip, length) = prefix?;
        if ip.is_ipv6() != v6 {
            return None;
        }
        Prefix::masked(ip, bits.min(length)).ok()
    }

    fn prefix(&self, u: &ResidentDnsUpstream, t: &Target) -> Option<Prefix> {
        let slot = self.policy.policies.get(self.rule, u);
        self.limit(match &slot.mode {
            Mode::Off => None,
            Mode::Manual { v4, v6 } => {
                if t.target.is_ipv4() {
                    *v4
                } else {
                    *v6
                }
            }
            Mode::Auto if !tcp_only(u.scheme) => None,
            _ => {
                let target = self.egress(&slot.mode, t)?;
                self.policy.probes.lookup(
                    &target,
                    &self.forwarders,
                    u,
                    self.sequence,
                    &self.policy.events,
                    slot,
                    self.started,
                )
            }
        })
    }

    fn egress(&self, mode: &Mode, t: &Target) -> Option<Target> {
        let target = t.target;
        let selection = match mode {
            Mode::Direct => ResidentDnsUpstreamSelection::Direct { mark: self.mark },
            Mode::ProxyGroup(_) | Mode::Node(_) => {
                let net = if target.is_ipv6() {
                    NetworkType::TCP6
                } else {
                    NetworkType::TCP4
                };
                let binding = self
                    .router
                    .as_ref()?
                    .proxy_selector
                    .ecs_binding(mode, net)?;
                ResidentDnsUpstreamSelection::Proxy {
                    binding: binding.with_route_socket_mark(self.mark),
                }
            }
            Mode::Auto => return Some(t.clone()),
            _ => return None,
        };
        Some(Target { target, selection })
    }
    fn prepare_member(
        &mut self,
        plan: &ResidentDnsPlan,
        u: &ResidentDnsUpstream,
    ) -> Option<Option<Prefix>> {
        let mode = &self.policy.policies.get(self.rule, u).mode;
        if matches!(mode, Mode::Off) || matches!(mode, Mode::Auto) && !tcp_only(u.scheme) {
            return Some(None);
        }
        if let Some(target) = u.target.literal_addr
            && (!matches!(mode, Mode::Auto) || self.router.is_none())
        {
            return Some(self.prefix(
                u,
                &Target {
                    target,
                    selection: ResidentDnsUpstreamSelection::Direct { mark: self.mark },
                },
            ));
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
                .then(|| self.limit(if first { *v4 } else { *v6 }));
        }
        if !matches!(mode, Mode::Auto) {
            let target = *addrs.first()?;
            if !addrs.iter().all(|addr| addr.is_ipv4() == target.is_ipv4()) {
                return None;
            }
            return Some(self.prefix(
                u,
                &Target {
                    target,
                    selection: ResidentDnsUpstreamSelection::Direct { mark: self.mark },
                },
            ));
        }
        let proto = L4Proto::Tcp;
        let (targets, failures) =
            transport::route::select_dns_upstream_targets(plan, u, &addrs, proto).ok()?;
        let mut prefixes = targets.iter().map(|t| self.prefix(u, t));
        let value = prefixes.next()?;
        // Check every candidate even after a mismatch: lookup also schedules
        // refreshes for the other paths and address families.
        let mut consistent = true;
        for candidate in prefixes {
            consistent &= candidate == value;
        }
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
        .try_with(|s| {
            !s.changed.load(Ordering::Acquire)
                && !s.retried.load(Ordering::Acquire)
                && !s.downgraded.load(Ordering::Acquire)
        })
        .unwrap_or(true)
}
pub(super) fn publishable() -> bool {
    ACTIVE
        .try_with(|s| !s.changed.load(Ordering::Acquire))
        .unwrap_or(true)
}

struct Injection {
    prefix: Prefix,
    scope: Option<u8>,
    trial: Option<cooldown::Trial>,
}

tokio::task_local! {
    static WITHOUT_SUBNET: ();
    static INJECTION: std::cell::Cell<Option<Injection>>;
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
            (result, INJECTION.with(|state| state.take()))
        })
        .await;
    let response = reply?;
    let Some(Injection {
        prefix,
        scope,
        trial,
    }) = injected
    else {
        return Ok((response, true));
    };
    let source = prefix.1;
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
    let confirmed = |reply: &[u8]| {
        reply[2] & 2 == 0
            && matches!(reply[3] & 15, 0 | 3)
            && DnsPacketView::parse(wire).is_ok_and(|req| {
                validate_dns_response_for_request(
                    &req,
                    reply,
                    u.scheme.requires_dns_response_id_match(),
                )
                .is_ok()
            })
            && matches!(dns::hot_path::validate_candidate_sections(reply), Ok(true))
    };
    if let Some(lease) = &trial
        && confirmed(&response)
    {
        ACTIVE.with(|s| s.policy.cooldown.recovered(u.index, prefix, lease));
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
            u.scheme.requires_dns_response_id_match(),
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
        let plain = WITHOUT_SUBNET.scope((), send()).await?;
        if confirmed(&plain)
            && let Some(key) = question_key(wire)
        {
            ACTIVE.with(|s| {
                if s.policy.cooldown.rejected(
                    u.index,
                    prefix,
                    &key,
                    refusal == "REFUSED",
                    trial.as_ref(),
                    std::time::Instant::now(),
                ) {
                    s.policy.events.emit(|| {
                        serde_json::json!({
                            "event":"dns_ecs", "upstream":u.tag, "ecs_action":"cooldown",
                            "rejected_rcode":refusal, "cooldown_seconds":cooldown::PERIOD.as_secs(),
                        })
                    });
                }
            });
        }
        return Ok((plain, false));
    }
    Ok((response, reusable))
}

fn question_key(wire: &[u8]) -> Option<DnsCacheKey> {
    response_cache::dns_cache_key_for_request(&DnsPacketView::parse(wire).ok()?).ok()
}

pub(super) struct Outgoing<'a> {
    original: &'a [u8],
    trial: Option<cooldown::Trial>,
    injected: Option<(IpPrefix, Vec<u8>)>,
}
pub(super) fn outgoing<'a>(
    u: &ResidentDnsUpstream,
    t: &Target,
    wire: &'a [u8],
) -> Result<Outgoing<'a>, ResidentDnsTransportError> {
    let mut trial = None;
    let value = ACTIVE
        .try_with(|s| {
            if WITHOUT_SUBNET.try_with(|_| ()).is_ok() {
                s.report(u, Some(t), None, wire, "fallback");
                return None;
            }
            let mut current = s.prefix(u, t);
            if let Some(expected) = s.expected(u.index)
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
            // An expired gate may have many contenders already admitted under
            // the original prefix. The winner probes. Others send plain and
            // share with their own flight, never cache under that prefix.
            if let Some(p) = current
                && s.policy.cooldown.active(u.index)
            {
                let Some(key) = question_key(wire) else {
                    s.downgraded.store(true, Ordering::Release);
                    return None;
                };
                match s
                    .policy
                    .cooldown
                    .check(u.index, p, &key, std::time::Instant::now(), true)
                {
                    cooldown::Decision::Plain => {
                        s.downgraded.store(true, Ordering::Release);
                        current = None;
                    }
                    cooldown::Decision::Trial(permit) => trial = Some(permit),
                    cooldown::Decision::Normal => {}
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
        trial,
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
            let _ = INJECTION.try_with(|state| {
                state.set(Some(Injection {
                    prefix: Prefix(prefix.addr(), prefix.bits()),
                    scope,
                    trial: self.trial,
                }))
            });
        } else {
            let _ = INJECTION.try_with(|state| state.set(None));
        }
        Ok(response)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/ecs.rs"]
mod tests;
