#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::PathBuf;
#[cfg(test)]
use std::pin::Pin;
use std::sync::{Arc, Mutex, atomic::Ordering};
#[cfg(test)]
use std::task::{Context, Poll};
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

#[cfg(test)]
use ::protocols::shadowsocks::{
    ShadowsocksRStreamDecoder, ShadowsocksRStreamEncoder, shadowsocksr_http_simple_origin_request,
};
#[cfg(test)]
use ::protocols::shared_transport::{
    GRPC_ACCEPT_ENCODING_HEADER, GRPC_CONTENT_TYPE_APPLICATION, GRPC_ENCODING_HEADER,
    GRPC_IDENTITY_ENCODING, GRPC_TE_HEADER, GRPC_TE_TRAILERS,
};
#[cfg(test)]
use ::routing::RoutingMatcher;
#[cfg(test)]
use ::support::BpfRoutingResult;
use ::tcp::{ResidentTcpDnsFuture, ResidentTcpDnsResolver, SharedResidentTcpDnsResolver};
#[cfg(test)]
use bytes::Bytes;
#[cfg(test)]
use core_types::OutboundIndex;
#[cfg(test)]
use datapath::TcpDialMode;
#[cfg(test)]
use datapath::{OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING, OUTBOUND_DIRECT};
#[cfg(test)]
use serde_json::Value;
use serde_json::json;
#[cfg(test)]
use tokio::io::AsyncWriteExt;
#[cfg(test)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
#[cfg(test)]
use tokio::net::TcpListener as TokioTcpListener;
use tokio::net::TcpStream as TokioTcpStream;
use tokio::time;

use super::ResidentDnsResolver;
use super::events::append_event;
use super::execution::tcp_execution_descriptor;
#[cfg(test)]
use super::plan::{
    ResidentProxyGroupPlan, SharedResidentProxyGroupMap, share_resident_proxy_groups,
};
#[cfg(test)]
use super::probe::{resident_tcp_probe_http_request, resident_tcp_probe_status_ok};
use super::{
    ResidentDataplaneMetrics, ResidentTaskSetShutdown, SharedResidentStopSignal,
    record_resident_task_completion, resident_normalized_socket_addr, resident_socket_addr_display,
    run_until_resident_stop, shutdown_resident_task_set,
};
use crate::dns_listener::{TransparentDnsLog, TransparentResolver};

pub(crate) use ::tcp::*;

#[derive(Clone)]
pub(crate) struct ResidentTcpDnsResolverPort {
    resolver: ResidentDnsResolver,
    log: TransparentDnsLog,
}

impl ResidentTcpDnsResolverPort {
    #[cfg(test)]
    pub(crate) fn shared(resolver: ResidentDnsResolver) -> SharedResidentTcpDnsResolver {
        Self::with_log(
            resolver,
            TransparentDnsLog::new(PathBuf::new(), Arc::default()),
        )
    }

    pub(crate) fn with_log(
        resolver: ResidentDnsResolver,
        log: TransparentDnsLog,
    ) -> SharedResidentTcpDnsResolver {
        Arc::new(Self { resolver, log })
    }
}

impl ResidentTcpDnsResolver for ResidentTcpDnsResolverPort {
    fn resolve_domain_has_ip_for_dial<'a>(
        &'a self,
        domain: &'a str,
        ip: IpAddr,
    ) -> ResidentTcpDnsFuture<'a, bool> {
        Box::pin(async move {
            self.resolver
                .resolve_domain_has_ip_for_dial(domain, ip)
                .await
        })
    }

    fn query_tcp_from<'a>(
        &'a self,
        peer: SocketAddr,
        original_dst: SocketAddr,
        request: &'a [u8],
    ) -> ResidentTcpDnsFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(self.log.query(
            TransparentResolver::Tcp(&self.resolver),
            peer,
            original_dst,
            request,
        ))
    }

    fn query_tcp<'a>(
        &'a self,
        original_dst: SocketAddr,
        request: &'a [u8],
    ) -> ResidentTcpDnsFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move { self.resolver.query_tcp(original_dst, request).await })
    }

    fn server_failure_response(&self, request: &[u8]) -> Result<Vec<u8>, String> {
        ResidentDnsResolver::server_failure_response(request)
    }
}

mod accept_loop;
pub(super) use self::accept_loop::*;
mod admission;
pub(crate) use self::admission::ResidentTcpAdmission;

#[cfg(test)]
#[path = "../tests/unit/tcp.rs"]
mod tests;

mod flow_registry;
pub(crate) use flow_registry::ResidentTcpFlowRegistry;

#[cfg(test)]
#[path = "../tests/unit/tcp/helpers.rs"]
mod test_helpers;
#[cfg(test)]
use self::test_helpers::{resident_tcp_router_for_test, resident_tcp_router_for_test_shared};
