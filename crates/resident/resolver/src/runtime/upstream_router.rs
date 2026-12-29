use super::*;
use ::lifecycle::ResidentHealthResuscitation;
use ::routing::userspace::MatchOutcome;
use std::sync::OnceLock;

// A router belongs to one immutable routing generation. Only literal targets
// have a stable match. Selection, socket marks and health still run per attempt.
#[derive(Debug)]
struct LiteralRoutes {
    target: SocketAddr,
    host: String,
    udp: OnceLock<MatchOutcome>,
    tcp: OnceLock<MatchOutcome>,
}

type LiteralTable = [OnceLock<Box<LiteralRoutes>>; 256];

#[derive(Clone, Debug)]
pub struct ResidentDnsUpstreamRouter {
    routing_matcher: RoutingMatcher,
    literals: Option<Arc<LiteralTable>>,
    pub(super) proxy_selector: Arc<dyn ResidentDnsProxySelector>,
    pub so_mark_from_dae: u32,
    health_resuscitation: Option<Arc<dyn ResidentHealthResuscitation>>,
}

#[derive(Clone, Debug)]
pub enum ResidentDnsUpstreamSelection {
    Direct { mark: u32 },
    Proxy { binding: ResidentProxyBinding },
}

#[derive(Clone, Debug)]
pub struct ResidentDnsUpstreamSelectionCandidate {
    pub selection: ResidentDnsUpstreamSelection,
    pub network_type: NetworkType,
    pub latency_ms: i64,
}

impl ResidentDnsUpstreamRouter {
    pub fn new(
        routing_matcher: RoutingMatcher,
        proxy_selector: Arc<dyn ResidentDnsProxySelector>,
        so_mark_from_dae: u32,
        health_resuscitation: Option<Arc<dyn ResidentHealthResuscitation>>,
    ) -> Self {
        Self {
            literals: routing_matcher
                .matches_destination_only()
                .then(|| Arc::new(std::array::from_fn(|_| OnceLock::new()))),
            routing_matcher,
            proxy_selector,
            so_mark_from_dae: effective_so_mark_from_dae(so_mark_from_dae),
            health_resuscitation,
        }
    }

    fn match_route(
        &self,
        upstream: &ResidentDnsUpstream,
        target: SocketAddr,
        route_l4proto: L4Proto,
    ) -> Result<MatchOutcome, String> {
        let slot = if let Some(literals) = &self.literals
            && upstream.target.literal_addr == Some(target)
        {
            let routes = literals[usize::from(upstream.index)].get_or_init(|| {
                Box::new(LiteralRoutes {
                    target,
                    host: upstream.target.host.clone(),
                    udp: OnceLock::new(),
                    tcp: OnceLock::new(),
                })
            });
            // An index reused in a different plan must not alias this entry.
            (routes.target == target && routes.host == upstream.target.host).then_some(
                match route_l4proto {
                    L4Proto::Udp => &routes.udp,
                    L4Proto::Tcp => &routes.tcp,
                },
            )
        } else {
            None
        };
        if let Some(outcome) = slot.and_then(OnceLock::get) {
            return Ok(*outcome);
        }
        let query = match route_l4proto {
            L4Proto::Tcp => Query::tcp(target.ip(), target.port(), upstream.target.host.clone()),
            L4Proto::Udp => Query::udp(target.ip(), target.port(), upstream.target.host.clone()),
        };
        let outcome = self
            .routing_matcher
            .match_query_detail(&query)
            .map_err(|err| {
                format!(
                    "route DNS upstream {} {} {}: {err}",
                    upstream.tag, upstream.target.authority, target,
                )
            })?;
        if let Some(slot) = slot {
            let _ = slot.set(outcome);
        }
        Ok(outcome)
    }

    pub fn select_candidate(
        &self,
        upstream: &ResidentDnsUpstream,
        target: SocketAddr,
        route_l4proto: L4Proto,
        proxy_network_type: NetworkType,
    ) -> Result<ResidentDnsUpstreamSelectionCandidate, String> {
        let outcome = self.match_route(upstream, target, route_l4proto)?;
        let mark = if outcome.mark == 0 {
            self.so_mark_from_dae
        } else {
            outcome.mark
        };
        match outcome.outbound.value() {
            OUTBOUND_DIRECT => Ok(ResidentDnsUpstreamSelectionCandidate {
                selection: ResidentDnsUpstreamSelection::Direct { mark },
                network_type: proxy_network_type,
                latency_ms: 0,
            }),
            OUTBOUND_BLOCK => Err(format!(
                "DNS upstream {} {} routed to block for {}",
                upstream.tag, upstream.target.authority, target
            )),
            OUTBOUND_CONTROL_PLANE_ROUTING => Err(format!(
                "DNS upstream {} {} still requires control-plane routing for {}; no recursive DNS upstream routing is admitted",
                upstream.tag, upstream.target.authority, target
            )),
            outbound => {
                let proxy = match self.proxy_selector.select(outbound, proxy_network_type) {
                    Ok(proxy) => proxy,
                    Err(err) => {
                        if err.no_alive
                            && let Some(resuscitator) = self.health_resuscitation.as_ref()
                        {
                            resuscitator.trigger(outbound, proxy_network_type.into());
                        }
                        return Err(err.message);
                    }
                };
                Ok(ResidentDnsUpstreamSelectionCandidate {
                    selection: ResidentDnsUpstreamSelection::Proxy {
                        binding: proxy.binding.with_route_socket_mark(mark),
                    },
                    network_type: proxy.network_type,
                    latency_ms: proxy.latency_ms,
                })
            }
        }
    }
}
