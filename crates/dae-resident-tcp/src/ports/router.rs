#![allow(clippy::too_many_arguments)]

use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use dae_datapath::{
    OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING, OUTBOUND_DIRECT, TcpDialMode,
    choose_dial_target, outbound_is_reserved,
};
use dae_ebpf_support::{BpfRoutingResult, RuntimeMapLookupHandle, open_map_fd};
use dae_resident_core::ResidentHealthResuscitation;
use dae_resident_plan::{ResidentProxyBinding, effective_so_mark_from_dae};
use dae_resident_transport::{
    AnyTlsOwnerRegistryHandle, Hysteria2OwnerRegistryHandle, JuicityOwnerRegistryHandle,
    TuicOwnerRegistryHandle,
};
use dae_routing::{Query, RoutingMatcher};

use crate::{
    SharedResidentTcpDnsResolver, SharedResidentTcpProxySelector, resident_tcp_network_type,
};

pub const BPF_L4_TCP: u8 = 6;
pub const TCP_SNIFF_BUFFER_LIMIT: usize = 64 * 1024;

pub struct ResidentTcpRouter {
    proxies: SharedResidentTcpProxySelector,
    pub routing_tuple_map_id: u32,
    routing_tuple_map_fd: RuntimeMapLookupHandle,
    pub routing_matcher: RoutingMatcher,
    dns: SharedResidentTcpDnsResolver,
    dial_mode: TcpDialMode,
    sniffing_timeout: Duration,
    pub so_mark_from_dae: u32,
    pub mptcp: bool,
    health_resuscitation: Option<Arc<dyn ResidentHealthResuscitation>>,
    hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
    tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
    juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
    anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
}

impl ResidentTcpRouter {
    pub fn new(
        proxies: SharedResidentTcpProxySelector,
        routing_tuple_map_id: Option<u32>,
        routing_matcher: RoutingMatcher,
        dns: SharedResidentTcpDnsResolver,
        dial_mode: TcpDialMode,
        sniffing_timeout: Duration,
        so_mark_from_dae: u32,
        mptcp: bool,
        health_resuscitation: Arc<dyn ResidentHealthResuscitation>,
        hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
        tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
        juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
        anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
    ) -> Result<Self, String> {
        if proxies.proxy_count() == 0 {
            return Err("resident TCP router needs at least one proxy outbound".to_owned());
        }
        let routing_tuple_map_id = routing_tuple_map_id.ok_or_else(|| {
            "resident TCP router needs routing_tuples_map id for compatible per-flow outbound selection"
                .to_owned()
        })?;
        let routing_tuple_map_fd = open_map_fd(routing_tuple_map_id).map_err(|err| {
            format!("open routing_tuples_map id {routing_tuple_map_id} for resident TCP: {err}")
        })?;
        Self::from_open_routing_tuple_map(
            proxies,
            routing_tuple_map_id,
            routing_tuple_map_fd,
            routing_matcher,
            dns,
            dial_mode,
            sniffing_timeout,
            so_mark_from_dae,
            mptcp,
            Some(health_resuscitation),
            hysteria2_owner_registry,
            tuic_owner_registry,
            juicity_owner_registry,
            anytls_owner_registry,
        )
    }

    fn from_open_routing_tuple_map(
        proxies: SharedResidentTcpProxySelector,
        routing_tuple_map_id: u32,
        routing_tuple_map_fd: OwnedFd,
        routing_matcher: RoutingMatcher,
        dns: SharedResidentTcpDnsResolver,
        dial_mode: TcpDialMode,
        sniffing_timeout: Duration,
        so_mark_from_dae: u32,
        mptcp: bool,
        health_resuscitation: Option<Arc<dyn ResidentHealthResuscitation>>,
        hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
        tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
        juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
        anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
    ) -> Result<Self, String> {
        if proxies.proxy_count() == 0 {
            return Err("resident TCP router needs at least one proxy outbound".to_owned());
        }
        Ok(Self {
            proxies,
            routing_tuple_map_id,
            routing_tuple_map_fd: RuntimeMapLookupHandle::new(routing_tuple_map_fd),
            routing_matcher,
            dns,
            dial_mode,
            sniffing_timeout,
            so_mark_from_dae: effective_so_mark_from_dae(so_mark_from_dae),
            mptcp,
            health_resuscitation,
            hysteria2_owner_registry,
            tuic_owner_registry,
            juicity_owner_registry,
            anytls_owner_registry,
        })
    }

    #[cfg(feature = "test-support")]
    pub fn new_for_test(
        proxies: SharedResidentTcpProxySelector,
        dns: SharedResidentTcpDnsResolver,
        routing_matcher: RoutingMatcher,
        dial_mode: TcpDialMode,
        sniffing_timeout: Duration,
        so_mark_from_dae: u32,
        mptcp: bool,
    ) -> Result<Self, String> {
        let routing_tuple_map_fd: OwnedFd = std::fs::File::open("/dev/null")
            .map_err(|err| format!("open /dev/null for resident TCP router test fd: {err}"))?
            .into();
        Self::from_open_routing_tuple_map(
            proxies,
            1,
            routing_tuple_map_fd,
            routing_matcher,
            dns,
            dial_mode,
            sniffing_timeout,
            so_mark_from_dae,
            mptcp,
            None,
            None,
            None,
            None,
            None,
        )
    }

    pub fn proxy_count(&self) -> usize {
        self.proxies.proxy_count()
    }

    pub fn dial_mode_name(&self) -> &'static str {
        self.dial_mode.as_str()
    }

    pub fn sniffing_timeout(&self) -> Duration {
        self.sniffing_timeout
    }

    pub fn dns(&self) -> SharedResidentTcpDnsResolver {
        Arc::clone(&self.dns)
    }

    pub fn hysteria2_owner_registry(&self) -> Option<Hysteria2OwnerRegistryHandle> {
        self.hysteria2_owner_registry.clone()
    }

    pub fn tuic_owner_registry(&self) -> Option<TuicOwnerRegistryHandle> {
        self.tuic_owner_registry.clone()
    }

    pub fn juicity_owner_registry(&self) -> Option<JuicityOwnerRegistryHandle> {
        self.juicity_owner_registry.clone()
    }

    pub fn anytls_owner_registry(&self) -> Option<AnyTlsOwnerRegistryHandle> {
        self.anytls_owner_registry.clone()
    }

    pub async fn select(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        sniffed_domain: &str,
    ) -> Result<TcpSelection, String> {
        let initial = self.lookup_routing_result(peer, original_dst)?;
        let domain_is_real = self
            .resolve_real_domain_for_dial(original_dst, sniffed_domain, initial.outbound)
            .await;
        self.select_from_routing_result_with_domain_real(
            peer,
            original_dst,
            sniffed_domain,
            initial,
            domain_is_real,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn select_from_routing_result(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        sniffed_domain: &str,
        initial: BpfRoutingResult,
    ) -> Result<TcpSelection, String> {
        self.select_from_routing_result_with_domain_real(
            peer,
            original_dst,
            sniffed_domain,
            initial,
            false,
        )
    }

    pub fn select_from_routing_result_with_domain_real(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        sniffed_domain: &str,
        initial: BpfRoutingResult,
        domain_is_real: bool,
    ) -> Result<TcpSelection, String> {
        let destination = original_dst;
        let first_choose = choose_dial_target(
            self.dial_mode,
            initial.outbound,
            destination,
            sniffed_domain,
            domain_is_real,
        );
        let userspace_route_executed =
            first_choose.should_reroute || initial.outbound == OUTBOUND_CONTROL_PLANE_ROUTING;
        let outcome =
            self.routing_matcher
                .resolve_flow(
                    initial.outbound,
                    initial.mark,
                    self.so_mark_from_dae,
                    userspace_route_executed.then(|| {
                        Query::tcp(original_dst.ip(), original_dst.port(), sniffed_domain)
                            .with_flow(peer, &initial.pname, initial.dscp, initial.mac)
                    }),
                )
                .map_err(|err| format!("resident TCP userspace reroute: {err}"))?;
        let final_outbound = outcome.outbound.value();
        let final_mark = outcome.mark;
        let userspace_route_must = outcome.must;
        let second_choose = userspace_route_executed.then(|| {
            choose_dial_target(
                self.dial_mode,
                final_outbound,
                destination,
                sniffed_domain,
                domain_is_real,
            )
        });
        let final_choose = second_choose.unwrap_or(first_choose);
        let route = TcpRouteSelection {
            initial_outbound: initial.outbound,
            final_outbound,
            final_mark,
            userspace_route_executed,
            userspace_route_must,
            dial_target: final_choose.dial_target,
            dial_ip: final_choose.dial_ip,
            log_metadata: TcpRoutingLogMetadata::from_bpf(&initial),
        };
        match final_outbound {
            OUTBOUND_DIRECT => Ok(TcpSelection::Direct(TcpDirectSelection {
                route,
                mptcp: self.mptcp,
            })),
            OUTBOUND_BLOCK => Ok(TcpSelection::Block(TcpBlockSelection { route })),
            _ => {
                let network_type = resident_tcp_network_type(original_dst.ip());
                let proxy = match self.proxies.select_proxy(
                    final_outbound,
                    network_type,
                    final_choose.dial_ip,
                ) {
                    Ok(proxy) => proxy,
                    Err(err) => {
                        if err.no_alive
                            && let Some(resuscitator) = self.health_resuscitation.as_ref()
                        {
                            resuscitator.trigger(final_outbound, network_type.into());
                        }
                        return Err(err.message);
                    }
                };
                let binding = proxy.with_route_socket_mark(route.final_mark);
                Ok(TcpSelection::Proxy(TcpProxySelection {
                    mptcp: self.mptcp,
                    route,
                    proxy: binding,
                }))
            }
        }
    }

    async fn resolve_real_domain_for_dial(
        &self,
        original_dst: SocketAddr,
        sniffed_domain: &str,
        outbound: u8,
    ) -> bool {
        if self.dial_mode != TcpDialMode::Domain
            || sniffed_domain.is_empty()
            || original_dst.ip().is_unspecified()
            || outbound_is_reserved(outbound)
        {
            return false;
        }
        self.dns
            .resolve_domain_has_ip_for_dial(sniffed_domain, original_dst.ip())
            .await
    }

    pub fn lookup_routing_result(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
    ) -> Result<BpfRoutingResult, String> {
        self.routing_tuple_map_fd
            .lookup_routing_result(peer, original_dst, BPF_L4_TCP)
            .map_err(|err| {
                format!(
                    "lookup routing_tuples_map id {} for {} -> {} tcp: {err}",
                    self.routing_tuple_map_id, peer, original_dst
                )
            })
    }
}

fn mac_string(raw: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]
    )
}

#[derive(Debug)]
pub struct TcpRouteSelection {
    pub initial_outbound: u8,
    pub final_outbound: u8,
    pub final_mark: u32,
    pub userspace_route_executed: bool,
    pub userspace_route_must: bool,
    pub dial_target: String,
    pub dial_ip: bool,
    pub log_metadata: TcpRoutingLogMetadata,
}

#[derive(Debug)]
pub struct TcpRoutingLogMetadata {
    pub pid: u32,
    pub dscp: u8,
    pub pname: String,
    pub mac: String,
}

impl TcpRoutingLogMetadata {
    pub fn from_bpf(result: &BpfRoutingResult) -> Self {
        Self {
            pid: result.pid,
            dscp: result.dscp,
            pname: Query::process_name_from_bytes(&result.pname).unwrap_or_default(),
            mac: mac_string(&result.mac),
        }
    }
}

#[derive(Debug)]
pub struct TcpProxySelection {
    pub route: TcpRouteSelection,
    pub proxy: ResidentProxyBinding,
    pub mptcp: bool,
}

#[derive(Debug)]
pub struct TcpDirectSelection {
    pub route: TcpRouteSelection,
    pub mptcp: bool,
}

#[derive(Debug)]
pub struct TcpBlockSelection {
    pub route: TcpRouteSelection,
}

#[derive(Debug)]
pub enum TcpSelection {
    Proxy(TcpProxySelection),
    Direct(TcpDirectSelection),
    Block(TcpBlockSelection),
}

pub struct TcpSniffReport {
    pub payload: Vec<u8>,
    pub domain: String,
    pub error: Option<String>,
}

impl TcpSniffReport {
    pub fn take_payload(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.payload)
    }
}

#[cfg(test)]
mod sniff_report_tests {
    use super::TcpSniffReport;

    #[test]
    fn taking_initial_payload_releases_report_capacity_and_preserves_metadata() {
        let mut report = TcpSniffReport {
            payload: vec![7_u8; 64 * 1024],
            domain: "example.com".to_owned(),
            error: Some("evidence".to_owned()),
        };

        let payload = report.take_payload();

        assert_eq!(payload.len(), 64 * 1024);
        assert_eq!(report.payload.capacity(), 0);
        assert_eq!(report.domain, "example.com");
        assert_eq!(report.error.as_deref(), Some("evidence"));
    }
}
