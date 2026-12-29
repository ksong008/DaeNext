use super::super::*;
use super::ResidentDnsTransportError;
use super::plain::{dns_transport_route_name, open_dns_tcp_stream_with_context_async};
use super::route::{
    ResidentDnsUpstreamRoutedTarget, race_dns_upstream_targets_with_refresh,
    refresh_dns_upstream_targets, resolved_upstream_targets, select_dns_upstream_targets,
};
use super::wire::{
    doh_request_target, http1_doh_keep_alive_request_bytes, http1_doh_request_bytes,
    parse_doh_http_response, read_doh_http1_close_response_async,
    read_http1_response_message_capped_async, restore_owned_dns_response_id,
    validate_doh_content_length,
};
use ::quic::system_ca::{SystemCaIdentity, system_ca_snapshot};
use rustls::ClientConfig as DnsTlsConfig;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

mod proxy;
pub(crate) use proxy::ProxyActivity;

mod https;

const DNS_HTTPS_H2_RETRY_COOLDOWN: std::time::Duration = RESIDENT_UDP_RESPONSE_TIMEOUT;
type ResidentDnsTlsContextCache = Mutex<BTreeMap<(SystemCaIdentity, String), Arc<DnsTlsConfig>>>;

fn lock_tls_context_cache(
    cache: &ResidentDnsTlsContextCache,
) -> MutexGuard<'_, BTreeMap<(SystemCaIdentity, String), Arc<DnsTlsConfig>>> {
    cache.lock().unwrap_or_else(|poisoned| {
        let mut contexts = poisoned.into_inner();
        // Rebuild with the normal CA and ALPN policy; live Arc users survive.
        contexts.clear();
        cache.clear_poison();
        contexts
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/transport/tls_https/poison.rs"]
mod poison_tests;
#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "../../../tests/unit/runtime/transport/tls_https/rustls.rs"]
mod rustls_tests;

pub async fn forward_dns_tls_async(
    upstream: &ResidentDnsUpstream,
    payload: &[u8],
    plan: &ResidentDnsPlan,
    forwarders: &Arc<ResidentDnsForwarderCache>,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ResidentDnsTransportError> {
    let resolved = resolved_upstream_targets(upstream, context.deadline())
        .await
        .map_err(ResidentDnsTransportError::message)?;
    let (targets, failures) =
        select_dns_upstream_targets(plan, upstream, resolved.as_slice(), L4Proto::Tcp)
            .map_err(ResidentDnsTransportError::message)?;
    race_dns_upstream_targets_with_refresh(
        upstream,
        &resolved,
        "forward DNS TLS to",
        targets,
        failures,
        forwarders.resources.upstream_candidate_race_width(),
        context,
        || async {
            refresh_dns_upstream_targets(
                plan,
                upstream,
                &resolved,
                L4Proto::Tcp,
                context.deadline(),
            )
            .await
        },
        |target| async move {
            forward_dns_tls_to_routed_target_async(upstream, target, payload, forwarders, context)
                .await
        },
    )
    .await
}

async fn forward_dns_tls_to_routed_target_async(
    upstream: &ResidentDnsUpstream,
    target: ResidentDnsUpstreamRoutedTarget,
    payload: &[u8],
    forwarders: &Arc<ResidentDnsForwarderCache>,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ResidentDnsTransportError> {
    let request = ecs::outgoing(upstream, &target, payload)?;
    let payload = request.payload();
    let started_at = std::time::Instant::now();
    let remote = target.target;
    let route = dns_transport_route_name(&target.selection);
    let mark = match &target.selection {
        ResidentDnsUpstreamSelection::Direct { mark } => *mark,
        ResidentDnsUpstreamSelection::Proxy { .. } => 0,
    };
    let forwarder = forwarders
        .tls_forwarder(upstream, remote, mark, &target.selection)
        .map_err(ResidentDnsTransportError::message)?;
    let result = forwarder
        .exchange(payload, context)
        .await
        .map_err(ResidentDnsTransportError::proxy);
    record_dns_transport_trace(|| ResidentDnsTransportTraceInput {
        upstream: upstream.tag.clone(),
        scheme: upstream.scheme.as_str(),
        target: remote,
        l4proto: L4Proto::Tcp,
        route,
        started_at,
        error: result.as_ref().err().map(ToString::to_string),
    });
    request.finish(result)
}

async fn return_dns_stream_to_pool<T>(pool: &AsyncMutex<Vec<T>>, permits: &Semaphore, stream: T) {
    let mut idle = pool.lock().await;
    if !permits.is_closed() && idle.len() < DNS_STREAM_POOL_MAX_IDLE {
        idle.push(stream);
    }
}

pub(super) async fn open_dns_tls_stream_async(
    upstream: &ResidentDnsUpstream,
    stream: TokioTcpStream,
    context: ProxyDnsRequestContext,
) -> Result<ResidentDnsTlsStream, String> {
    open_dns_tls_with_alpn(upstream, stream, &[], context).await
}

pub(crate) async fn open_dns_tls_with_alpn(
    upstream: &ResidentDnsUpstream,
    stream: TokioTcpStream,
    alpn: &[&str],
    context: ProxyDnsRequestContext,
) -> Result<ResidentDnsTlsStream, String> {
    let context = budget::handshake(context);
    let tls_context = tls_config_for_authority(alpn, &upstream.target.authority)?;
    let name = rustls::pki_types::ServerName::try_from(upstream.target.host.clone())
        .map_err(|err| format!("invalid DNS TLS server name: {err}"))?;
    let handshake = tokio_rustls::TlsConnector::from(tls_context).connect(name, stream);
    let tls = time::timeout_at(context.deadline(), handshake)
        .await
        .map_err(|_| "DNS TLS handshake timeout".to_owned())?
        .map_err(|err| {
            format!(
                "connect DNS TLS upstream {} {}: {err}",
                upstream.tag, upstream.target.authority
            )
        })?;
    crate::domain_routing::timings::handshake(
        !alpn.is_empty(),
        tls.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
    );
    Ok(Box::new(tls))
}

fn tls_config_for_authority(alpn: &[&str], authority: &str) -> Result<Arc<DnsTlsConfig>, String> {
    static CACHE: OnceLock<ResidentDnsTlsContextCache> = OnceLock::new();
    let snapshot =
        system_ca_snapshot().map_err(|err| format!("load DNS system CA bundle: {err}"))?;
    let key = (
        snapshot.identity().clone(),
        format!("{authority}\0{}", alpn.join("\0")),
    );
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some(context) = lock_tls_context_cache(cache).get(&key).cloned() {
        return Ok(context);
    }
    let context = build_dns_tls_config(&snapshot, alpn)?;
    let mut guard = lock_tls_context_cache(cache);
    guard.retain(|(identity, _), _| identity == &key.0);
    if guard.len() >= 128 && !guard.contains_key(&key) {
        guard.pop_first();
    }
    Ok(guard.entry(key).or_insert(context).clone())
}

fn build_dns_tls_config(
    snapshot: &tls::SystemCaSnapshot,
    alpn: &[&str],
) -> Result<Arc<DnsTlsConfig>, String> {
    let mut config = DnsTlsConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| format!("configure DNS TLS versions: {err}"))?
    .with_root_certificates(Arc::clone(snapshot.rustls_roots()))
    .with_no_client_auth();
    config.alpn_protocols = alpn
        .iter()
        .map(|protocol| protocol.as_bytes().to_vec())
        .collect();
    Ok(Arc::new(config))
}

pub async fn forward_dns_https_async(
    upstream: &ResidentDnsUpstream,
    payload: &[u8],
    plan: &ResidentDnsPlan,
    forwarders: &Arc<ResidentDnsForwarderCache>,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ResidentDnsTransportError> {
    let resolved = resolved_upstream_targets(upstream, context.deadline())
        .await
        .map_err(ResidentDnsTransportError::message)?;
    let (targets, failures) =
        select_dns_upstream_targets(plan, upstream, resolved.as_slice(), L4Proto::Tcp)
            .map_err(ResidentDnsTransportError::message)?;
    race_dns_upstream_targets_with_refresh(
        upstream,
        &resolved,
        "forward DNS HTTPS to",
        targets,
        failures,
        forwarders.resources.upstream_candidate_race_width(),
        context,
        || async {
            refresh_dns_upstream_targets(
                plan,
                upstream,
                &resolved,
                L4Proto::Tcp,
                context.deadline(),
            )
            .await
        },
        |target| async move {
            forward_dns_https_to_routed_target_async(upstream, target, payload, forwarders, context)
                .await
        },
    )
    .await
}

async fn forward_dns_https_to_routed_target_async(
    upstream: &ResidentDnsUpstream,
    target: ResidentDnsUpstreamRoutedTarget,
    payload: &[u8],
    forwarders: &Arc<ResidentDnsForwarderCache>,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ResidentDnsTransportError> {
    let request = ecs::outgoing(upstream, &target, payload)?;
    let payload = request.payload();
    let started_at = std::time::Instant::now();
    let remote = target.target;
    let route = dns_transport_route_name(&target.selection);
    let result = match &target.selection {
        ResidentDnsUpstreamSelection::Direct { mark } => {
            let forwarder = forwarders
                .https_forwarder(upstream, remote, *mark, &target.selection)
                .map_err(ResidentDnsTransportError::message)?;
            forwarder.exchange(payload, context).await
        }
        ResidentDnsUpstreamSelection::Proxy { binding } => {
            let forwarder = forwarders
                .https_forwarder(
                    upstream,
                    remote,
                    binding.effective_socket_mark(),
                    &target.selection,
                )
                .map_err(ResidentDnsTransportError::message)?;
            let transport = forwarders.proxy_tcp_transport.as_deref().ok_or_else(|| {
                ResidentDnsTransportError::message(
                    "resident DNS proxy TCP transport is unavailable",
                )
            })?;
            Box::pin(forwarder.exchange_proxy(payload, binding, transport, context))
                .await
                .map_err(|error| ResidentDnsTransportError::proxy(error.with_context(remote)))
        }
    };
    record_dns_transport_trace(|| ResidentDnsTransportTraceInput {
        upstream: upstream.tag.clone(),
        scheme: upstream.scheme.as_str(),
        target: remote,
        l4proto: L4Proto::Tcp,
        route,
        started_at,
        error: result.as_ref().err().map(ToString::to_string),
    });
    request.finish(result)
}

async fn open_dns_https_h2_tls_stream_async(
    upstream: &ResidentDnsUpstream,
    stream: TokioTcpStream,
    context: ProxyDnsRequestContext,
) -> Result<ResidentDnsTlsStream, String> {
    let tls = open_dns_tls_with_alpn(upstream, stream, &["h2"], context).await?;
    let negotiated = tls.get_ref().1.alpn_protocol();
    if negotiated != Some(b"h2".as_slice()) {
        return Err(format!(
            "DNS HTTPS upstream {} {} did not negotiate HTTP/2",
            upstream.tag, upstream.target.authority
        ));
    }
    Ok(tls)
}

#[derive(Debug)]
struct DnsH2ExchangeError {
    detail: String,
    connection: bool,
    response_started: bool,
}

impl DnsH2ExchangeError {
    fn transport(context: &str, error: h2::Error) -> Self {
        Self {
            detail: format!("{context}: {error}"),
            connection: error.is_io() || error.is_go_away(),
            response_started: false,
        }
    }

    fn is_connection(&self) -> bool {
        self.connection
    }
}

impl From<String> for DnsH2ExchangeError {
    fn from(detail: String) -> Self {
        Self {
            detail,
            connection: false,
            response_started: false,
        }
    }
}

impl std::fmt::Display for DnsH2ExchangeError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(&self.detail)
    }
}

async fn forward_dns_https_over_h2_async(
    upstream: &ResidentDnsUpstream,
    payload: &[u8],
    sender: &mut h2::client::SendRequest<Bytes>,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, DnsH2ExchangeError> {
    let doh = build_doh_request(
        &upstream.target.authority,
        &upstream.target.authority,
        &upstream.path,
        payload,
    )
    .map_err(|err| format!("build DoH HTTP/2 request: {err}"))?;
    let uri = if let Some(query) = doh.dns_query.as_deref() {
        format!(
            "https://{}{}",
            upstream.target.authority,
            doh_request_target(&upstream.path, Some(query))
        )
    } else {
        format!("https://{}{}", upstream.target.authority, upstream.path)
    };
    let mut request = Request::builder()
        .version(http::Version::HTTP_2)
        .method(doh.method.as_str())
        .uri(uri)
        .header(http::header::ACCEPT, DOH_MEDIA_TYPE);
    if !doh.content_type.is_empty() {
        request = request.header(http::header::CONTENT_TYPE, doh.content_type.as_str());
    }
    let request = request
        .body(())
        .map_err(|err| format!("build DoH HTTP/2 request: {err}"))?;
    time::timeout_at(context.deadline(), async {
        let mut sender = sender.clone().ready().await.map_err(|err| {
            DnsH2ExchangeError::transport("wait for DoH HTTP/2 stream capacity", err)
        })?;
        let (response, mut body_sender) = sender
            .send_request(request, doh.body.is_empty())
            .map_err(|err| DnsH2ExchangeError::transport("send DoH HTTP/2 request headers", err))?;
        if !doh.body.is_empty() {
            body_sender
                .send_data(Bytes::copy_from_slice(&doh.body), true)
                .map_err(|err| DnsH2ExchangeError::transport("send DoH HTTP/2 body", err))?;
        }
        let response = response.await.map_err(|err| {
            DnsH2ExchangeError::transport("receive DoH HTTP/2 response headers", err)
        })?;
        validate_doh_content_length(response.headers())?;
        let status = response.status();
        let content_type = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .map(|value| value.as_bytes())
            .unwrap_or_default();
        validate_doh_response(status.as_u16(), status.as_str(), content_type)
            .map_err(|err| err.to_string())?;
        let mut body = response.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|err| DnsH2ExchangeError {
                response_started: true,
                ..DnsH2ExchangeError::transport("receive DoH HTTP/2 response body", err)
            })?;
            if out.len().saturating_add(chunk.len()) > DNS_DOH_RESPONSE_READ_LIMIT {
                return Err(format!(
                    "DoH HTTP/2 response exceeds read limit {DNS_DOH_RESPONSE_READ_LIMIT}"
                )
                .into());
            }
            out.extend_from_slice(&chunk);
            body.flow_control()
                .release_capacity(chunk.len())
                .map_err(|error| format!("release DoH HTTP/2 receive capacity: {error}"))?;
        }
        restore_owned_dns_response_id(payload, out).map_err(DnsH2ExchangeError::from)
    })
    .await
    .map_err(|_| DnsH2ExchangeError::from("DNS HTTPS HTTP/2 exchange timeout".to_owned()))?
    .map_err(|mut err| {
        err.detail = format!(
            "forward DNS over HTTP/2 to upstream {} {}: {err}",
            upstream.tag, upstream.target.authority
        );
        err
    })
}

async fn forward_dns_https_over_reusable_stream_async(
    upstream: &ResidentDnsUpstream,
    tls: &mut ResidentDnsTlsStream,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let doh = build_doh_request(
        &upstream.target.authority,
        &upstream.target.authority,
        &upstream.path,
        payload,
    )
    .map_err(|err| format!("build DoH request: {err}"))?;
    let request_target = doh_request_target(&upstream.path, doh.dns_query.as_deref());
    let request = http1_doh_keep_alive_request_bytes(&doh, &request_target);
    time::timeout(RESIDENT_UDP_RESPONSE_TIMEOUT, async {
        tls.write_all(&request)
            .await
            .map_err(|err| format!("write DoH request: {err}"))?;
        tls.flush()
            .await
            .map_err(|err| format!("flush DoH request: {err}"))?;
        let raw = read_http1_response_message_capped_async(tls, DNS_DOH_HTTP_READ_LIMIT).await?;
        parse_doh_http_response(payload, &raw)
    })
    .await
    .map_err(|_| "DNS HTTPS exchange timeout".to_owned())?
    .map_err(|err| {
        format!(
            "forward DNS over HTTPS to upstream {} {}: {err}",
            upstream.tag, upstream.target.authority
        )
    })
}

#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "../../../tests/unit/runtime/transport/tls_https.rs"]
pub(super) mod tests;

#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "../../../tests/unit/runtime/transport/tls_https/h2_lifecycle.rs"]
mod h2_lifecycle_tests;
