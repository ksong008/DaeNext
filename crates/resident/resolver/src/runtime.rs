use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use ::routing::{IpPrefix, Query, RoutingMatcher};
use bytes::{Buf, Bytes};
use config::{Config, DynamicFunctionValue, Function, Param, RoutingRule};
use datapath::{OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING, OUTBOUND_DIRECT};
use dialer::{L4Proto, NetworkType};
use dns::{
    DNS_DEFAULT_PORT, DOH_MEDIA_TYPE, DnsCacheKey, DnsDomainSet, DnsPacketView,
    DnsRequestMatchKind, DnsRequestMatchSpec, DnsRequestOutboundIndex, DnsResponseCachePlan,
    DnsResponseMatchKind, DnsResponseMatchSpec, DnsResponseOutboundIndex, RequestMatcher,
    ResponseMatcher, build_doh_request, dns_data_with_zero_id, restore_packed_response_request_id,
    validate_dns_packet_response_for_request_fast, validate_doh_response,
};
use http::Request;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::time;

use ::lifecycle::{
    RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, RESIDENT_UDP_RESPONSE_TIMEOUT, ResidentDataplaneMetrics,
    ResidentDnsResourceProfile, SharedResidentStopSignal, apply_udp_socket_buffer_tuning,
    set_socket_mark,
};
use ::transport::{
    ObservedQuicEndpoint, QuicEndpointCallerClass, QuicEndpointIdentityRole,
    QuicEndpointOpenContext, QuicEndpointProtocol, open_direct_tcp_connection_async,
    scope_quic_endpoint_observation,
};
use proxy_model::{ResidentProxyBinding, effective_so_mark_from_dae};

pub(crate) mod budget;
mod ecs;
mod emergency;
mod health;
mod prefetch;
use crate::cache::RefreshGuard;
mod listener;
mod named;
mod request;
mod views;
use self::request::handle_resident_dns_request_without_preference;
pub use self::request::{
    handle_resident_dns_local_trace_async, handle_resident_dns_local_udp_trace_async,
    handle_resident_dns_tcp_async, handle_resident_dns_udp_async,
};
mod response_cache;
#[cfg(any(test, feature = "test-support"))]
pub use self::response_cache::{dns_cache_key_for_request, record_accepted_dns_response};
use self::response_cache::{
    dns_response_has_any_ip, record_accepted_dns_response_async,
    remove_dns_response_cache_for_request,
};
mod response_routing;
#[cfg(test)]
use response_cache::dns_response_cache_key_for_request_action;

/// One bounded DNS TLS stream type keeps framing, pooling, and HTTP/2 ownership
/// identical across all DNS TLS transports. BoringSSL is selected at handshake
/// construction and errors never trigger a provider fallback.
pub enum ResidentDnsTlsStream {
    Boring(tokio_boring::SslStream<TokioTcpStream>),
}

impl AsyncRead for ResidentDnsTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Self::Boring(stream) = self.get_mut();
        Pin::new(stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ResidentDnsTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let Self::Boring(stream) = self.get_mut();
        Pin::new(stream).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let Self::Boring(stream) = self.get_mut();
        Pin::new(stream).poll_write_vectored(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        let Self::Boring(stream) = self;
        stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let Self::Boring(stream) = self.get_mut();
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let Self::Boring(stream) = self.get_mut();
        Pin::new(stream).poll_shutdown(cx)
    }
}

impl ResidentDnsTlsStream {
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        let Self::Boring(stream) = self;
        stream.ssl().selected_alpn_protocol().map(ToOwned::to_owned)
    }
}

mod dedicated;
pub(crate) mod exchanges;
pub use dedicated::resolve_dedicated_host;
mod flight;
mod resource_lifetime;
pub use resource_lifetime::ResidentDnsResourceLease;
mod reload;
pub mod routing;
mod trace_summary;
pub mod transport;
pub mod upstream_model;
mod upstream_router;
pub use self::reload::ResidentDnsReloadHandle;
use self::reload::ResidentDnsReloadRestoreReport;
pub use self::reload::ResidentDnsReloadSnapshot;
use self::routing::{
    build_request_matcher, build_response_matcher, parse_dns_upstreams,
    parse_request_default_action, parse_response_default_action,
};
pub use self::trace_summary::{ResidentDnsTraceSummary, ResidentDnsTransportTrace};
use self::trace_summary::{
    ResidentDnsTransportTraceInput, capture_dns_transport_trace_async, record_dns_transport_trace,
};
pub use self::transport::udp_multiplex::{
    DnsRequestIdAllocator, ResidentDnsUdpActorCompletion, ResidentDnsUdpActorExecutor,
    ResidentDnsUdpActorLifecycle, ResidentDnsUdpActorRegistration,
};
use self::transport::{
    ResidentDnsTcpMultiplexHandle, ResidentDnsTransportError, forward_dns_tcp_asis_async,
    forward_dns_to_upstream_async,
};

pub use self::upstream_model::{
    ResidentDnsForwarderCache, ResidentDnsForwarderCacheState, ResidentDnsForwarderEntry,
    ResidentDnsForwarderEntryKind, ResidentDnsForwarderKey, ResidentDnsForwarderSelectionKey,
    ResidentDnsForwarderTransport, ResidentDnsH2Forwarder, ResidentDnsH2Recovery,
    ResidentDnsH3Forwarder, ResidentDnsHealthForwarderClose, ResidentDnsHealthForwarderLease,
    ResidentDnsHttpsForwarder, ResidentDnsProxyH3Forwarder, ResidentDnsProxyQuicForwarder,
    ResidentDnsQuicForwarder, ResidentDnsRequestAction, ResidentDnsResolvedTargetSnapshot,
    ResidentDnsResponseAction, ResidentDnsRetiredForwarder, ResidentDnsTargetRefreshOwner,
    ResidentDnsTargetRefreshOwnerTask, ResidentDnsTcpConnectionKind, ResidentDnsTcpForwarder,
    ResidentDnsTcpMultiplexConnection, ResidentDnsTlsForwarder, ResidentDnsUdpForwarder,
    ResidentDnsUdpForwarderShard, ResidentDnsUpstream, ResidentDnsUpstreamScheme,
    ResidentDnsUpstreamTarget, ResidentDnsUpstreams,
};
pub use self::upstream_router::ResidentDnsUpstreamRouter;
pub use self::upstream_router::ResidentDnsUpstreamSelection;
pub(crate) use crate::{
    DNS_MAX_UDP_MESSAGE_SIZE, ResidentDnsDomainRouting, build_dns_server_failure_response,
};
use crate::{
    ResidentDnsDomainRoutingReloadSnapshot, ResidentDnsDomainRoutingRestoreReport,
    ResidentDnsGeodata, ResidentDnsProxySelector, ResidentDnsProxyTcpTransport,
    ResidentDnsProxyUdpBridge, ResidentDnsProxyUdpForwarder, ResidentDnsProxyUdpTransport,
    ResidentDnsQuicEndpointTransport, ResidentDnsResponseCacheKey, ResidentDnsResponseCacheScope,
    ResidentDnsRuntimeCache, ResidentDnsRuntimeCacheSnapshot, ResidentDnsTransportOwnerObservation,
    ResidentDnsTransportPorts, ResidentDnsUdpRuntimeConfig, build_reject_response,
    exchange_resident_proxy_dns_tcp_stream, probe_resident_proxy_dns_udp_with_forwarder_async,
    run_resident_proxy_dns_tcp_connection,
};
pub use ::transport::{
    DnsTcpFrameReader, ProxyDnsRequestContext, ProxyDnsRequestError, ProxyDnsRequestFailure,
    ProxyDnsRequestStage, ResolvedHostAddrs, write_dns_tcp_payload_async,
};

pub const DNS_QTYPE_A: u16 = 1;
pub const DNS_QTYPE_AAAA: u16 = 28;
pub const DNS_RESPONSE_READ_LIMIT: usize = DNS_MAX_UDP_MESSAGE_SIZE;
pub const DNS_RESPONSE_REROUTE_LIMIT: usize = 4;
pub const DNS_DOH_RESPONSE_READ_LIMIT: usize = u16::MAX as usize;
pub const DNS_DOH_HTTP_READ_LIMIT: usize = 1024 * 1024;
pub const DNS_DOH_HEADER_READ_LIMIT: usize = 64 * 1024;
pub const DNS_TLS_DEFAULT_PORT: u16 = 853;
pub const DNS_HTTPS_DEFAULT_PORT: u16 = 443;
pub const DNS_DEFAULT_DOH_PATH: &str = "/dns-query";
pub const DNS_DOH3_ALPN: &str = "h3";
pub const DNS_DOQ_ALPN: &str = "doq";
pub const DNS_FORWARDER_CACHE_MAX_ENTRIES: usize = 128;
pub const DNS_STREAM_POOL_MAX_STREAMS: usize = 16;
pub const DNS_STREAM_POOL_MAX_IDLE: usize = 8;
pub const DNS_MULTIPLEX_MAX_CONCURRENT_STREAMS: usize = 128;
pub const DNS_TRACE_CACHE_UNRESOLVED: &str = "unresolved";
pub const DNS_TRACE_CACHE_BYPASS: &str = "bypass";
pub const DNS_TRACE_CACHE_HIT: &str = "hit";
pub const DNS_TRACE_CACHE_LOCKED_HIT: &str = "locked-hit";
pub const DNS_TRACE_CACHE_MISS: &str = "miss";
pub const DNS_TRACE_ROUTING_UNRESOLVED: &str = "unresolved";
pub const DNS_TRACE_ROUTING_ASIS: &str = "asis";
pub const DNS_TRACE_ROUTING_UPSTREAM: &str = "upstream";
pub const DNS_TRACE_ROUTING_CACHE: &str = "cache";
pub const DNS_TRACE_ROUTING_ACCEPT: &str = "accept";
pub const DNS_TRACE_ROUTING_REJECT: &str = "reject";
pub const DNS_TRACE_REASON_REQUEST_REJECTED: &str = "dns.routing.request rejected query";
pub const DNS_TRACE_REASON_CACHE_HIT: &str = "resident DNS cache hit";
pub const DNS_TRACE_REASON_CACHE_LOCKED_HIT: &str = "resident DNS cache hit after inflight wait";
pub const DNS_TRACE_REASON_ASIS_ACCEPTED: &str = "resident DNS asis response accepted";
pub const DNS_TRACE_REASON_ASIS_REJECTED: &str = "resident DNS asis response rejected";
pub const DNS_TRACE_REASON_UPSTREAM_ACCEPTED: &str = "resident DNS upstream response accepted";
pub const DNS_TRACE_REASON_UPSTREAM_REJECTED: &str = "resident DNS upstream response rejected";
pub const DNS_TRANSPORT_ROUTE_DIRECT: &str = "direct";
pub const DNS_TRANSPORT_ROUTE_PROXY: &str = "proxy";
pub const DNS_TRANSPORT_TARGET_FAMILY_IPV4: &str = "ipv4";
pub const DNS_TRANSPORT_TARGET_FAMILY_IPV6: &str = "ipv6";
pub const DNS_TRANSPORT_OUTCOME_SUCCESS: &str = "success";
pub const DNS_TRANSPORT_OUTCOME_ERROR: &str = "error";

async fn acquire_dns_permit<'a>(
    semaphore: &'a Semaphore,
    context: &'static str,
    request: ProxyDnsRequestContext,
) -> Result<tokio::sync::SemaphorePermit<'a>, String> {
    request
        .ensure(ProxyDnsRequestStage::Queued)
        .map_err(|error| error.to_string())?;
    time::timeout_at(request.deadline(), semaphore.acquire())
        .await
        .map_err(|_| format!("{context} concurrency wait timeout"))?
        .map_err(|_| format!("{context} concurrency limiter is closed"))
}

#[derive(Clone, Debug)]
pub struct ResidentDnsPolicy {
    pub request_matcher: Option<RequestMatcher>,
    pub response_matcher: Option<ResponseMatcher>,
    cache_ttl: u32,
    max_ttl: u32,
    pub fixed_domain_ttl: Arc<BTreeMap<String, i64>>,
    pub ipversion_prefer: Option<u16>,
    pub mark: u32,
}

/// Bound actions carry upstream refresh handles. Keep those, the cache and
/// forwarders outside the shareable matcher and TTL policy.
#[derive(Clone, Debug)]
pub struct ResidentDnsPlan {
    policy: Arc<ResidentDnsPolicy>,
    emergency: Option<Arc<emergency::Emergency>>,
    prefetch: Option<Arc<prefetch::Prefetch>>,
    views: Arc<views::Views>,
    ecs: Option<Arc<ecs::Policy>>,
    pub request_actions: Vec<ResidentDnsRequestAction>,
    pub request_default_action: ResidentDnsRequestAction,
    pub response_actions: Vec<ResidentDnsResponseAction>,
    pub response_default_action: ResidentDnsResponseAction,
    pub domain_routing: Option<Arc<ResidentDnsDomainRouting>>,
    pub cache: Arc<ResidentDnsRuntimeCache>,
    pub forwarders: Arc<ResidentDnsForwarderCache>,
    pub upstream_router: Option<Arc<ResidentDnsUpstreamRouter>>,
    pub target_refresh_owner: Option<Arc<ResidentDnsTargetRefreshOwner>>,
}

impl std::ops::Deref for ResidentDnsPlan {
    type Target = ResidentDnsPolicy;
    fn deref(&self) -> &Self::Target {
        &self.policy
    }
}

// Builders can edit a private copy. Published plans are behind Arc and expose
// only shared access, including when a request outlives its generation.
impl std::ops::DerefMut for ResidentDnsPlan {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.policy)
    }
}

#[derive(Clone)]
pub struct ResidentDnsResolver {
    plan: Arc<ResidentDnsPlan>,
    _resources: Option<ResidentDnsResourceLease>,
}

impl ResidentDnsResolver {
    pub fn new(plan: Arc<ResidentDnsPlan>) -> Self {
        Self {
            plan,
            _resources: None,
        }
    }

    pub fn with_resource_lease(mut self, lease: ResidentDnsResourceLease) -> Self {
        self._resources = Some(lease);
        self
    }

    pub async fn resolve_domain_has_ip_for_dial(&self, domain: &str, ip: IpAddr) -> bool {
        self.plan.resolve_domain_has_ip_for_dial(domain, ip).await
    }

    pub async fn trace_tcp_from(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        request: &[u8],
    ) -> Result<ResidentDnsQueryResult, String> {
        request::trace_transparent(
            &self.plan,
            peer,
            original_dst,
            request,
            ResidentDnsAsisTransport::Tcp,
        )
        .await
    }

    pub async fn query_tcp_from(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        request: &[u8],
    ) -> Result<Vec<u8>, String> {
        views::CLIENT
            .scope(peer.ip(), self.query_tcp(original_dst, request))
            .await
    }

    pub async fn query_tcp(
        &self,
        original_dst: SocketAddr,
        request: &[u8],
    ) -> Result<Vec<u8>, String> {
        handle_resident_dns_tcp_async(&self.plan, original_dst, request).await
    }

    pub fn server_failure_response(request: &[u8]) -> Result<Vec<u8>, String> {
        build_dns_server_failure_response(request)
    }
}

#[derive(Clone)]
pub struct ResidentDnsDispatcher {
    plan: Arc<ResidentDnsPlan>,
    _resources: Option<ResidentDnsResourceLease>,
}

impl ResidentDnsDispatcher {
    pub fn new(plan: Arc<ResidentDnsPlan>) -> Self {
        Self {
            plan,
            _resources: None,
        }
    }

    pub fn with_resource_lease(mut self, lease: ResidentDnsResourceLease) -> Self {
        self._resources = Some(lease);
        self
    }

    pub fn asis(mark: u32) -> Self {
        Self::new(Arc::new(ResidentDnsPlan::asis(mark)))
    }

    pub async fn trace_udp_from(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        request: &[u8],
    ) -> Result<ResidentDnsQueryResult, String> {
        request::trace_transparent(
            &self.plan,
            peer,
            original_dst,
            request,
            ResidentDnsAsisTransport::Udp,
        )
        .await
    }

    pub async fn query_udp_from(
        &self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        request: &[u8],
    ) -> Result<Vec<u8>, String> {
        views::CLIENT
            .scope(peer.ip(), self.query_udp(original_dst, request))
            .await
    }

    pub async fn query_udp(
        &self,
        original_dst: SocketAddr,
        request: &[u8],
    ) -> Result<Vec<u8>, String> {
        handle_resident_dns_udp_async(&self.plan, original_dst, request).await
    }

    pub async fn close_unleased_forwarders(&self, deadline: time::Instant) -> Option<Value> {
        if self._resources.is_some() {
            return None;
        }
        Some(self.plan.shutdown_forwarders(deadline).await)
    }

    pub async fn shutdown_forwarders(&self, deadline: time::Instant) -> Value {
        self.close_unleased_forwarders(deadline)
            .await
            .unwrap_or_else(Self::leased_forwarder_report)
    }

    pub fn leased_forwarder_report() -> Value {
        serde_json::json!({
            "status": "pass", "terminalShutdown": false,
            "completionMode": "resource-lease-owner",
            "reason": "dispatcher retirement releases its lease; the tracked owner closes pools after their last user"
        })
    }

    pub fn server_failure_response(request: &[u8]) -> Result<Vec<u8>, String> {
        build_dns_server_failure_response(request)
    }
}

#[derive(Clone, Debug)]
pub struct ResidentDnsQueryResult {
    pub response: Vec<u8>,
    pub trace: ResidentDnsTraceSummary,
}

impl ResidentDnsPlan {
    pub fn asis(mark: u32) -> Self {
        let mark = effective_so_mark_from_dae(mark);
        Self {
            views: Arc::default(),
            ecs: None,
            prefetch: None,
            emergency: None,
            policy: Arc::new(ResidentDnsPolicy {
                request_matcher: None,
                response_matcher: None,
                cache_ttl: 0,
                max_ttl: 0,
                fixed_domain_ttl: Arc::default(),
                ipversion_prefer: None,
                mark,
            }),
            request_actions: Vec::new(),
            request_default_action: ResidentDnsRequestAction::AsIs,
            response_actions: Vec::new(),
            response_default_action: ResidentDnsResponseAction::Accept,
            domain_routing: None,
            cache: Arc::new(ResidentDnsRuntimeCache::default()),
            forwarders: Arc::new(ResidentDnsForwarderCache::default()),
            upstream_router: None,
            target_refresh_owner: None,
        }
    }

    pub fn with_domain_routing(
        mut self,
        domain_routing: Option<Arc<ResidentDnsDomainRouting>>,
    ) -> Self {
        self.domain_routing = domain_routing;
        self
    }

    pub fn with_upstream_routing(
        mut self,
        upstream_router: Option<Arc<ResidentDnsUpstreamRouter>>,
    ) -> Self {
        self.upstream_router = upstream_router;
        self
    }

    pub fn with_udp_runtime_resources_and_transports(
        mut self,
        runtime: ResidentDnsUdpRuntimeConfig,
        metrics: Arc<ResidentDataplaneMetrics>,
        executor: tokio::runtime::Handle,
        udp_executor: Arc<ResidentDnsUdpActorExecutor>,
        transports: ResidentDnsTransportPorts,
    ) -> Self {
        self.forwarders = Arc::new(ResidentDnsForwarderCache::new_with_proxy_transports(
            runtime,
            metrics,
            Some(executor),
            udp_executor,
            transports.proxy_tcp(),
            transports.proxy_udp(),
            transports.quic_endpoint(),
        ));
        self
    }

    pub async fn shutdown_forwarders(&self, deadline: time::Instant) -> Value {
        if let Some(ecs) = &self.ecs {
            ecs.shutdown();
        }
        self.forwarders.shutdown(deadline).await
    }

    pub fn take_target_refresh_owner_task(
        &self,
        stop: SharedResidentStopSignal,
    ) -> Result<Option<ResidentDnsTargetRefreshOwnerTask>, String> {
        match self.target_refresh_owner.as_ref() {
            Some(owner) => owner.take_task(stop),
            None => Ok(None),
        }
    }

    pub async fn probe_proxy_dns_udp_health(
        &self,
        binding: ResidentProxyBinding,
        target: SocketAddr,
        lookup_host: &str,
    ) -> Result<(), String> {
        let lease = self
            .forwarders
            .acquire_health_proxy_udp_forwarder(target, binding)
            .await?;
        let result =
            probe_resident_proxy_dns_udp_with_forwarder_async(lease.forwarder(), lookup_host).await;
        let release = lease.release().await;
        match (result, release) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => Err(format!(
                "{error}; health forwarder cleanup failed: {cleanup}"
            )),
        }
    }

    pub fn reload_handle(&self) -> ResidentDnsReloadHandle {
        ResidentDnsReloadHandle::new(Arc::clone(&self.cache), self.domain_routing.clone())
    }

    pub fn restore_reload_snapshot(
        &self,
        snapshot: &ResidentDnsReloadSnapshot,
    ) -> Result<ResidentDnsReloadRestoreReport, String> {
        ResidentDnsReloadRestoreReport::restore_into(self, snapshot)
    }

    pub fn activate_domain_routing_generation(&self) -> Result<(), String> {
        match self.domain_routing.as_ref() {
            Some(domain_routing) => domain_routing.activate_generation(),
            None => Ok(()),
        }
    }

    pub async fn resolve_domain_has_ip_for_dial(&self, domain: &str, destination: IpAddr) -> bool {
        let first_qtype = if destination.is_ipv4() {
            DNS_QTYPE_A
        } else {
            DNS_QTYPE_AAAA
        };
        let second_qtype = if first_qtype == DNS_QTYPE_A {
            DNS_QTYPE_AAAA
        } else {
            DNS_QTYPE_A
        };
        self.cached_domain_has_ip(domain, first_qtype, true)
            || self
                .resolve_domain_qtype_has_ip_for_dial(domain, first_qtype)
                .await
            || self.cached_domain_has_ip(domain, second_qtype, true)
            || self
                .resolve_domain_qtype_has_ip_for_dial(domain, second_qtype)
                .await
    }

    pub fn cached_domain_has_ip(&self, domain: &str, qtype: u16, ignore_fixed_ttl: bool) -> bool {
        let key = DnsCacheKey::new(domain, qtype, 1);
        self.cache
            .lookup_key_has_any_ip(&key, ignore_fixed_ttl)
            .unwrap_or(false)
    }

    async fn resolve_domain_qtype_has_ip_for_dial(&self, domain: &str, qtype: u16) -> bool {
        let Ok(query) = build_dns_query_packet(0, domain, qtype) else {
            return false;
        };
        let Ok(request) = DnsPacketView::parse(&query) else {
            return false;
        };
        let synthetic_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DNS_DEFAULT_PORT);
        let Ok(response) =
            handle_resident_dns_request_without_preference(self, synthetic_dst, &request, None)
                .await
        else {
            return false;
        };
        dns_response_has_any_ip(&response).unwrap_or(false)
    }
}

pub fn build_resident_dns_plan_with_refresh_interval(
    config: &Config,
    geodata: &dyn ResidentDnsGeodata,
    refresh_interval: std::time::Duration,
) -> Result<ResidentDnsPlan, String> {
    let so_mark_from_dae = effective_so_mark_from_dae(config.global.so_mark_from_dae);
    let ecs = ecs::Policy::compile(config)?;
    let unwrapped = ecs::unwrap_routes(config)?;
    let config = unwrapped.as_ref().unwrap_or(config);
    let named = named::Resolvers::new(config)?;
    let expanded = named.expand_config(config)?;
    let config = expanded.as_ref().unwrap_or(config);
    let upstreams = parse_dns_upstreams(config, refresh_interval)?;
    let (target_refresh_owner, target_refresh_handle) =
        ResidentDnsTargetRefreshOwner::new(ResidentDnsResourceProfile::selected());
    upstreams.install_target_refresh(target_refresh_handle);
    let fixed_domain_ttl = parse_fixed_domain_ttl(&config.dns.fixed_domain_ttl)?;
    let ipversion_prefer = parse_ipversion_prefer(config.dns.ipversion_prefer)?;
    let request_default_action =
        parse_request_default_action(&config.dns.routing.request.fallback, &upstreams.by_tag)?;
    let request_matcher = build_request_matcher(config, &upstreams, geodata)?;
    let response_default_action =
        parse_response_default_action(&config.dns.routing.response.fallback, &upstreams.by_tag)?;
    let response_matcher = build_response_matcher(config, &upstreams, geodata)?;
    let emergency = emergency::Emergency::compile(config, &upstreams, so_mark_from_dae)?;
    Ok(ResidentDnsPlan {
        emergency,
        ecs,
        views: Arc::new(views::Views::compile(config, &named, &upstreams)?),
        prefetch: config
            .dns
            .prefetch
            .then(|| Arc::new(prefetch::Prefetch::new())),
        policy: Arc::new(ResidentDnsPolicy {
            request_matcher,
            response_matcher,
            cache_ttl: config.dns.cache_ttl,
            max_ttl: config.dns.max_ttl,
            fixed_domain_ttl: Arc::new(fixed_domain_ttl),
            ipversion_prefer,
            mark: so_mark_from_dae,
        }),
        request_actions: upstreams.request_actions,
        request_default_action,
        response_actions: upstreams.response_actions,
        response_default_action,
        domain_routing: None,
        cache: Arc::new(ResidentDnsRuntimeCache::configured(
            config.dns.stale_retention,
            config.dns.cache_size,
        )),
        forwarders: Arc::new(ResidentDnsForwarderCache::default()),
        upstream_router: None,
        target_refresh_owner: Some(target_refresh_owner),
    })
}

fn parse_ipversion_prefer(value: i32) -> Result<Option<u16>, String> {
    match value {
        0 => Ok(None),
        4 => Ok(Some(DNS_QTYPE_A)),
        6 => Ok(Some(DNS_QTYPE_AAAA)),
        other => Err(format!("unknown dns.ipversion_prefer: {other}")),
    }
}

fn parse_fixed_domain_ttl(values: &[String]) -> Result<BTreeMap<String, i64>, String> {
    let mut fixed = BTreeMap::new();
    for raw in values {
        let (domain, ttl) = raw
            .split_once(':')
            .ok_or_else(|| format!("bad dns.fixed_domain_ttl entry {raw:?}: missing ':'"))?;
        let domain = canonical_fixed_ttl_domain(domain);
        if domain.is_empty() {
            return Err(format!(
                "bad dns.fixed_domain_ttl entry {raw:?}: domain is empty"
            ));
        }
        fixed.insert(domain, parse_i64_base0(ttl.trim())?);
    }
    Ok(fixed)
}

fn canonical_fixed_ttl_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_i64_base0(raw: &str) -> Result<i64, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("failed to parse ttl: empty value".to_owned());
    }
    let (negative, digits) = raw
        .strip_prefix('-')
        .map(|rest| (true, rest))
        .unwrap_or((false, raw));
    let (base, digits) = if let Some(rest) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (16, rest)
    } else if digits.len() > 1 && digits.starts_with('0') {
        (8, &digits[1..])
    } else {
        (10, digits)
    };
    let parsed = i64::from_str_radix(digits, base)
        .map_err(|err| format!("failed to parse ttl {raw:?}: {err}"))?;
    Ok(if negative { -parsed } else { parsed })
}

pub fn unix_now() -> i64 {
    crate::clock::cache_now()
}

pub fn dns_request_action_name(action: &ResidentDnsRequestAction) -> &'static str {
    match action {
        ResidentDnsRequestAction::AsIs => DNS_TRACE_ROUTING_ASIS,
        ResidentDnsRequestAction::Reject => DNS_TRACE_ROUTING_REJECT,
        ResidentDnsRequestAction::Group(group) => group.strategy(),
        ResidentDnsRequestAction::Upstream(_) => DNS_TRACE_ROUTING_UPSTREAM,
    }
}

fn dns_response_action_name(action: &ResidentDnsResponseAction) -> &'static str {
    match action {
        ResidentDnsResponseAction::Accept => DNS_TRACE_ROUTING_ACCEPT,
        ResidentDnsResponseAction::Group(group) => group.strategy(),
        ResidentDnsResponseAction::Reject => DNS_TRACE_ROUTING_REJECT,
        ResidentDnsResponseAction::Upstream(_) => DNS_TRACE_ROUTING_UPSTREAM,
    }
}

pub fn dns_response_rcode(response: &[u8]) -> Option<u16> {
    let low = u16::from(*response.get(3)? & 15);
    Some((u16::from(crate::edns::extended_rcode(response)?) << 4) | low)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResidentDnsAsisTransport {
    Udp,
    Tcp,
}

pub fn build_dns_query_packet(id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let domain = domain.trim();
    if domain.is_empty() || domain.parse::<IpAddr>().is_ok() {
        return Err(format!("not a resolvable domain name: {domain:?}"));
    }
    let mut packet = Vec::with_capacity(12 + domain.len() + 6);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    dns::encode_dns_name_into(&mut packet, domain)
        .map_err(|error| format!("invalid DNS query name: {error}"))?;
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    Ok(packet)
}

pub fn validate_dns_response_for_request(
    request: &DnsPacketView<'_>,
    response: &[u8],
    require_matching_id: bool,
) -> Result<(), String> {
    let response = DnsPacketView::parse(response)
        .map_err(|err| format!("parse DNS response for request validation: {err}"))?;
    validate_dns_packet_response_for_request_fast(request, Some(&response), require_matching_id)
        .map_err(|err| format!("validate DNS response for request: {err:?}"))
}

#[cfg(test)]
#[path = "../tests/unit/runtime/cache.rs"]
mod cache_tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "../tests/support/runtime/helpers.rs"]
mod test_support;

#[cfg(feature = "test-support")]
#[path = "../tests/support/runtime/shared.rs"]
mod shared_helpers;
#[cfg(feature = "test-support")]
pub use self::shared_helpers::build_resident_dns_plan;

#[cfg(test)]
#[path = "../tests/unit/runtime.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/runtime/upstream_group.rs"]
mod upstream_group_tests;
