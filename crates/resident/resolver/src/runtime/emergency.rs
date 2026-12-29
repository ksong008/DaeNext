//! One monitor per live DNS plan. Dormant until repeated foreground failures.
//! The emergency transport is never part of a primary race or a health check.
use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::sync::atomic::{AtomicU64, Ordering::*};
use std::time::Duration;
use tokio::sync::{Notify, RwLock};

const SUSPECT: u64 = 3;
const PROBING: u64 = 4;
const INTERVAL: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const TTL: u32 = 30;
// Outside the user-defined upstream index space. Never used as a rule target.
const INDEX: u8 = u8::MAX;

#[derive(Debug)]
pub(super) struct Emergency {
    primaries: Vec<ResidentDnsUpstream>,
    pub action: ResidentDnsRequestAction,
    // 0..=2 consecutive failed logical queries, 3 pending, 4 checking,
    // higher values are distinct outages, also used for cache/flight isolation.
    state: AtomicU64,
    wake: Notify,
    // Per-outage DNS response commits only. This is local to a single DNS plan.
    response_commit: RwLock<()>,
}

impl Emergency {
    pub fn compile(
        config: &Config,
        upstreams: &ResidentDnsUpstreams,
        mark: u32,
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(addr) = config.global.emergency_resolver() else {
            return Ok(None);
        };
        let mut primaries = Vec::<ResidentDnsUpstream>::new();
        let mut include = |u: ResidentDnsUpstream| {
            if !primaries.iter().any(|v| {
                v.scheme == u.scheme && v.target.authority == u.target.authority && v.path == u.path
            }) {
                primaries.push(u);
            }
        };
        // Named groups have already been expanded. Exclude unused definitions
        // and view-only upstreams. Resolve aliases to their physical endpoints.
        let rules = &config.dns.routing;
        let request = routing::dynamic_to_optional_single_function(&rules.request.fallback)?;
        for f in rules
            .request
            .rules
            .iter()
            .map(|r| &r.outbound)
            .chain(request.iter())
        {
            match routing::parse_request_action_function(f, &upstreams.by_tag, "emergency primary")?
            {
                ResidentDnsRequestAction::Upstream(u) => include(u),
                ResidentDnsRequestAction::Group(g) => {
                    g.members.iter().cloned().for_each(&mut include)
                }
                _ => {}
            }
        }
        let response = routing::dynamic_to_optional_single_function(&rules.response.fallback)?;
        for f in rules
            .response
            .rules
            .iter()
            .map(|r| &r.outbound)
            .chain(response.iter())
        {
            match routing::parse_response_action_function(
                f,
                &upstreams.by_tag,
                "emergency redirect",
            )? {
                ResidentDnsResponseAction::Upstream(u) => include(u),
                ResidentDnsResponseAction::Group(g) => {
                    g.members.iter().cloned().for_each(&mut include)
                }
                _ => {}
            }
        }
        if primaries.is_empty() {
            return Ok(None);
        }
        let upstream = routing::parse_dns_upstream_with_refresh_interval(
            INDEX,
            "global.fallback_resolver",
            &config.global.fallback_resolver,
            addr,
            mark,
            INTERVAL,
        )?;
        Ok(Some(Arc::new(Self {
            primaries,
            action: ResidentDnsRequestAction::Upstream(upstream),
            state: AtomicU64::new(0),
            wake: Notify::new(),
            response_commit: RwLock::new(()),
        })))
    }

    pub fn epoch(&self) -> Option<u64> {
        let n = self.state.load(Acquire);
        (n > PROBING).then_some(n)
    }

    /// Hold through the cache commit, never across the upstream exchange.
    /// Recovery takes the write side, so the epoch cannot end after validation.
    pub(super) async fn begin_response_commit(
        &self,
        epoch: u64,
    ) -> Option<tokio::sync::RwLockReadGuard<'_, ()>> {
        let guard = self.response_commit.read().await;
        (self.epoch() == Some(epoch)).then_some(guard)
    }

    pub fn failed(&self) {
        if self
            .state
            .try_update(AcqRel, Acquire, |n| (n < SUSPECT).then_some(n + 1))
            == Ok(SUSPECT - 1)
        {
            self.wake.notify_one();
        }
    }

    pub async fn recovered(&self) {
        // No atomic writes on the healthy path. Serialize recovery with the
        // final commit, never with the actual exchange.
        let n = self.state.load(Acquire);
        if n == 0 {
            return;
        }
        if n > PROBING {
            let _guard = self.response_commit.write().await;
            let _ = self.state.compare_exchange(n, 0, AcqRel, Acquire);
        } else {
            let _ = self.state.compare_exchange(n, 0, AcqRel, Acquire);
        }
    }

    pub async fn monitor(&self, plan: &ResidentDnsPlan) {
        let mut epoch = PROBING;
        loop {
            self.wake.notified().await;
            if self
                .state
                .compare_exchange(SUSPECT, PROBING, AcqRel, Acquire)
                .is_err()
            {
                continue;
            }
            let mut expected = PROBING;
            loop {
                let down = self.all_down(plan).await;
                if !down {
                    self.recovered().await;
                    break;
                }
                if expected == PROBING {
                    epoch += 1;
                    if self
                        .state
                        .compare_exchange(PROBING, epoch, AcqRel, Acquire)
                        .is_err()
                    {
                        break;
                    }
                    expected = epoch;
                }
                time::sleep(INTERVAL).await;
                if self.state.load(Acquire) != expected {
                    break;
                }
            }
            // Bound probe traffic during recurring, partial failures.
            time::sleep(INTERVAL).await;
        }
    }

    async fn all_down(&self, plan: &ResidentDnsPlan) -> bool {
        let mut pending = self.primaries.iter();
        let mut probes = FuturesUnordered::new();
        for u in pending.by_ref().take(4) {
            probes.push(probe(plan, u));
        }
        while let Some(failed) = probes.next().await {
            if !failed {
                return false;
            }
            if let Some(next) = pending.next() {
                probes.push(probe(plan, next));
            }
        }
        !self.primaries.is_empty()
    }
}

// Independent, fixed public names. Never send a client question across
// groups to establish global reachability. A single SERVFAIL is ambiguous.
async fn probe(plan: &ResidentDnsPlan, upstream: &ResidentDnsUpstream) -> bool {
    // A background lease cannot hedge. Give TCP its own deadline after
    // UDP silence instead of letting UDP consume both transports' budget.
    if upstream.scheme == ResidentDnsUpstreamScheme::TcpUdp {
        let mut target = upstream.clone();
        target.scheme = ResidentDnsUpstreamScheme::Udp;
        if !probe_transport(plan, &target).await {
            return false;
        }
        target.scheme = ResidentDnsUpstreamScheme::Tcp;
        return probe_transport(plan, &target).await;
    }
    probe_transport(plan, upstream).await
}

async fn probe_transport(plan: &ResidentDnsPlan, upstream: &ResidentDnsUpstream) -> bool {
    for name in ["example.com.", "example.org."] {
        let Ok(query) = build_dns_query_packet(fastrand::u16(..), name, DNS_QTYPE_A) else {
            return false;
        };
        let admission = budget::Request::new(plan.forwarders.resources, query.len(), true);
        let context = ProxyDnsRequestContext::from_timeout(PROBE_TIMEOUT);
        let Ok(slot) = admission.first(context.deadline()).await else {
            return false;
        };
        let result = budget::scoped(
            Some(slot),
            forward_dns_to_upstream_async(upstream, &query, plan, &plan.forwarders, context),
        )
        .await;
        let wire = match result {
            Err(e) => return e.allows_stale_response() && !e.is_udp_truncated(),
            Ok(wire) => wire,
        };
        let Ok(request) = DnsPacketView::parse(&query) else {
            return false;
        };
        if validate_dns_response_for_request(
            &request,
            &wire,
            upstream.scheme.requires_dns_response_id_match(),
        )
        .is_err()
            || !dns::hot_path::validate_candidate_sections(&wire).unwrap_or(false)
            || wire[2] & 2 != 0
            || wire[3] & 15 != 2
        {
            return false;
        }
    }
    true
}

pub(super) fn eligible(key: &DnsCacheKey, request: &DnsPacketView<'_>) -> bool {
    if (key.view_id != 0 && !ecs::managed(key.view_id))
        || key.qclass != 1
        || request.packet()[2] & 1 == 0
        || dns::DnsRequestReuse::from_request(request).is_none()
    {
        return false;
    }
    let name = key.qname.trim_end_matches('.');
    // Single-label names, local discovery, special-use zones and reverse
    // lookups must not be disclosed to a public emergency resolver.
    name.contains('.')
        && ![
            "local",
            "localhost",
            "localdomain",
            "lan",
            "intranet",
            "internal",
            "corp",
            "home",
            "arpa",
            "onion",
            "invalid",
            "test",
        ]
        .contains(&name.rsplit('.').next().unwrap_or(""))
}

// When GeoIP asks for a second stage, accept only if that stage would
// unconditionally accept these addresses from every member. Do not follow
// redirects recursively or bypass a source-specific deny.
pub(super) fn accepted(
    plan: &ResidentDnsPlan,
    key: &DnsCacheKey,
    wire: &[u8],
    action: &ResidentDnsResponseAction,
) -> Result<bool, String> {
    let targets = match action {
        ResidentDnsResponseAction::Reject => return Ok(false),
        ResidentDnsResponseAction::Accept => return Ok(true),
        ResidentDnsResponseAction::Upstream(u) => std::slice::from_ref(u),
        ResidentDnsResponseAction::Group(g) => &g.members,
    };
    for u in targets {
        if !matches!(
            routing::response_action(plan, key, wire, DnsRequestOutboundIndex(u.index))?,
            ResidentDnsResponseAction::Accept
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/emergency.rs"]
mod tests;
