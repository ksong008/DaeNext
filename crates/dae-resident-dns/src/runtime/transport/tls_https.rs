use super::super::*;
use super::ResidentDnsTransportError;
use super::plain::{dns_transport_route_name, open_dns_tcp_stream_with_context_async};
use super::route::{
    ResidentDnsUpstreamRoutedTarget, race_dns_upstream_targets_with_refresh,
    refresh_dns_upstream_targets, resolved_upstream_targets, select_dns_upstream_targets,
};
use super::wire::{
    doh_request_target, forward_dns_framed_stream_with_reader_async,
    http1_doh_keep_alive_request_bytes, http1_doh_request_bytes, parse_doh_http_response,
    read_doh_http1_close_response_async, read_http1_response_message_capped_async,
    restore_dns_response_id, validate_doh_content_length,
};
use dae_outbound_quic::system_ca::{SystemCaIdentity, system_ca_snapshot};
use rustls::ClientConfig as DnsTlsConfig;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

mod proxy;

use self::proxy::{forward_dns_https_to_proxy_async, forward_dns_tls_to_proxy_async};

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
mod poison_tests;
#[cfg(all(test, feature = "dns-runtime-tests"))]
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
        select_dns_upstream_targets(plan, upstream, resolved.to_vec(), L4Proto::Tcp)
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
    let started_at = std::time::Instant::now();
    let remote = target.target;
    let route = dns_transport_route_name(&target.selection);
    let result = match &target.selection {
        ResidentDnsUpstreamSelection::Direct { mark } => {
            let forwarder = forwarders
                .tls_forwarder(upstream, remote, *mark, &target.selection)
                .map_err(ResidentDnsTransportError::message)?;
            forwarder.exchange(payload, context).await
        }
        ResidentDnsUpstreamSelection::Proxy { binding } => forward_dns_tls_to_proxy_async(
            upstream,
            remote,
            payload,
            binding.clone(),
            forwarders.proxy_tcp_transport.clone().ok_or_else(|| {
                ResidentDnsTransportError::message(
                    "resident DNS proxy TCP transport is unavailable",
                )
            })?,
            context,
        )
        .await
        .map_err(|error| ResidentDnsTransportError::proxy(error.with_context(remote))),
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
    result
}

impl ResidentDnsTlsForwarder {
    async fn exchange(
        &self,
        payload: &[u8],
        context: ProxyDnsRequestContext,
    ) -> Result<Vec<u8>, ResidentDnsTransportError> {
        match self.exchange_once(payload, true, context).await {
            Ok(response) => Ok(response),
            Err(first_err) => {
                self.exchange_once(payload, false, context)
                    .await
                    .map_err(|retry_err| {
                        ResidentDnsTransportError::combined_attempts(
                            "DNS TLS pooled forwarder retry",
                            first_err,
                            retry_err,
                        )
                    })
            }
        }
    }

    async fn exchange_once(
        &self,
        payload: &[u8],
        use_idle: bool,
        context: ProxyDnsRequestContext,
    ) -> Result<Vec<u8>, ResidentDnsTransportError> {
        let _permit = acquire_dns_permit(&self.permits, "DNS TLS stream pool", context)
            .await
            .map_err(ResidentDnsTransportError::message)?;
        let mut stream = if use_idle {
            match self.idle.lock().await.pop() {
                Some(stream) => stream,
                None => {
                    let stream = open_dns_tcp_stream_with_context_async(
                        &self.upstream,
                        self.target,
                        self.mark,
                        context,
                    )
                    .await
                    .map_err(ResidentDnsTransportError::proxy)?;
                    ResidentDnsTlsConnection {
                        tls: open_dns_tls_stream_async(&self.upstream, stream, context)
                            .await
                            .map_err(ResidentDnsTransportError::message)?,
                        reader: DnsTcpFrameReader::default(),
                    }
                }
            }
        } else {
            let stream = open_dns_tcp_stream_with_context_async(
                &self.upstream,
                self.target,
                self.mark,
                context,
            )
            .await
            .map_err(ResidentDnsTransportError::proxy)?;
            ResidentDnsTlsConnection {
                tls: open_dns_tls_stream_async(&self.upstream, stream, context)
                    .await
                    .map_err(ResidentDnsTransportError::message)?,
                reader: DnsTcpFrameReader::default(),
            }
        };
        let result = time::timeout_at(
            context.deadline(),
            forward_dns_framed_stream_with_reader_async(
                &mut stream.reader,
                &mut stream.tls,
                payload,
            ),
        )
        .await
        .map_err(|_| ResidentDnsTransportError::message("DNS TLS exchange timeout"))?
        .map_err(|err| {
            ResidentDnsTransportError::message(format!(
                "forward DNS over TLS to upstream {} {}: {err}",
                self.upstream.tag, self.upstream.target.authority
            ))
        });
        if result.is_ok() {
            return_dns_stream_to_pool(&self.idle, &self.permits, stream).await;
        }
        result
    }
}

async fn return_dns_stream_to_pool<T>(pool: &AsyncMutex<Vec<T>>, permits: &Semaphore, stream: T) {
    let mut idle = pool.lock().await;
    if !permits.is_closed() && idle.len() < DNS_STREAM_POOL_MAX_IDLE {
        idle.push(stream);
    }
}

async fn open_dns_tls_stream_async(
    upstream: &ResidentDnsUpstream,
    stream: TokioTcpStream,
    context: ProxyDnsRequestContext,
) -> Result<ResidentDnsTlsStream, String> {
    open_dns_tls_with_alpn(upstream, stream, &[], context).await
}

async fn open_dns_tls_with_alpn(
    upstream: &ResidentDnsUpstream,
    stream: TokioTcpStream,
    alpn: &[&str],
    context: ProxyDnsRequestContext,
) -> Result<ResidentDnsTlsStream, String> {
    let tls_context = resident_dns_tls_config(alpn)?;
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
    Ok(Box::new(tls))
}

fn resident_dns_tls_config(alpn: &[&str]) -> Result<Arc<DnsTlsConfig>, String> {
    static CACHE: OnceLock<ResidentDnsTlsContextCache> = OnceLock::new();
    let snapshot =
        system_ca_snapshot().map_err(|err| format!("load DNS system CA bundle: {err}"))?;
    let key = (snapshot.identity().clone(), alpn.join("\0"));
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some(context) = lock_tls_context_cache(cache).get(&key).cloned() {
        return Ok(context);
    }
    let context = build_dns_tls_config(&snapshot, alpn)?;
    let mut guard = lock_tls_context_cache(cache);
    guard.retain(|(identity, _), _| identity == &key.0);
    Ok(guard.entry(key).or_insert(context).clone())
}

fn build_dns_tls_config(
    snapshot: &dae_tls::SystemCaSnapshot,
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
        select_dns_upstream_targets(plan, upstream, resolved.to_vec(), L4Proto::Tcp)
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
        ResidentDnsUpstreamSelection::Proxy { binding } => forward_dns_https_to_proxy_async(
            upstream,
            remote,
            payload,
            binding.clone(),
            forwarders.proxy_tcp_transport.clone().ok_or_else(|| {
                ResidentDnsTransportError::message(
                    "resident DNS proxy TCP transport is unavailable",
                )
            })?,
            context,
        )
        .await
        .map_err(|error| ResidentDnsTransportError::proxy(error.with_context(remote))),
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
    result
}

impl ResidentDnsHttpsForwarder {
    async fn exchange(
        &self,
        payload: &[u8],
        context: ProxyDnsRequestContext,
    ) -> Result<Vec<u8>, ResidentDnsTransportError> {
        let mut h2_error = None;
        if self.h2_retry_ready() {
            match self.exchange_h2(payload, context).await {
                Ok(response) => return Ok(response),
                Err(err) => {
                    h2_error = Some(err);
                }
            }
        }
        self.exchange_http1(payload, context)
            .await
            .map_err(|http1_err| match h2_error {
                Some(h2_err) => ResidentDnsTransportError::combined_attempts(
                    "DNS HTTPS HTTP/2 and HTTP/1.1 fallback",
                    h2_err,
                    http1_err,
                ),
                None => http1_err,
            })
    }

    async fn exchange_http1(
        &self,
        payload: &[u8],
        context: ProxyDnsRequestContext,
    ) -> Result<Vec<u8>, ResidentDnsTransportError> {
        match self.exchange_http1_once(payload, true, context).await {
            Ok(response) => Ok(response),
            Err(first_err) => self
                .exchange_http1_once(payload, false, context)
                .await
                .map_err(|retry_err| {
                    ResidentDnsTransportError::combined_attempts(
                        "DNS HTTPS HTTP/1.1 pooled forwarder retry",
                        first_err,
                        retry_err,
                    )
                }),
        }
    }

    async fn exchange_http1_once(
        &self,
        payload: &[u8],
        use_idle: bool,
        context: ProxyDnsRequestContext,
    ) -> Result<Vec<u8>, ResidentDnsTransportError> {
        let _permit = acquire_dns_permit(
            &self.http1_permits,
            "DNS HTTPS HTTP/1.1 stream pool",
            context,
        )
        .await
        .map_err(ResidentDnsTransportError::message)?;
        let mut stream = if use_idle {
            match self.http1_idle.lock().await.pop() {
                Some(stream) => stream,
                None => {
                    let stream = open_dns_tcp_stream_with_context_async(
                        &self.upstream,
                        self.target,
                        self.mark,
                        context,
                    )
                    .await
                    .map_err(ResidentDnsTransportError::proxy)?;
                    open_dns_https_tls_stream_async(&self.upstream, stream, context)
                        .await
                        .map_err(ResidentDnsTransportError::message)?
                }
            }
        } else {
            let stream = open_dns_tcp_stream_with_context_async(
                &self.upstream,
                self.target,
                self.mark,
                context,
            )
            .await
            .map_err(ResidentDnsTransportError::proxy)?;
            open_dns_https_tls_stream_async(&self.upstream, stream, context)
                .await
                .map_err(ResidentDnsTransportError::message)?
        };
        let result = time::timeout_at(
            context.deadline(),
            forward_dns_https_over_reusable_stream_async(&self.upstream, &mut stream, payload),
        )
        .await
        .map_err(|_| {
            ResidentDnsTransportError::message("DNS HTTPS HTTP/1.1 absolute deadline expired")
        })?
        .map_err(ResidentDnsTransportError::message);
        if result.is_ok() {
            return_dns_stream_to_pool(&self.http1_idle, &self.http1_permits, stream).await;
        }
        result
    }

    async fn exchange_h2(
        &self,
        payload: &[u8],
        context: ProxyDnsRequestContext,
    ) -> Result<Vec<u8>, ResidentDnsTransportError> {
        let _permit = acquire_dns_permit(&self.h2_permits, "DNS HTTPS HTTP/2 stream pool", context)
            .await
            .map_err(ResidentDnsTransportError::message)?;
        let connection = self.h2_sender(context).await?;
        let mut sender = connection.sender.clone();
        let result =
            forward_dns_https_over_h2_async(&self.upstream, payload, &mut sender, context).await;
        if result.as_ref().is_err_and(|error| error.is_connection()) {
            self.invalidate_h2(&connection, context).await;
        }
        result.map_err(|error| ResidentDnsTransportError::message(error.to_string()))
    }

    async fn h2_sender(
        &self,
        context: ProxyDnsRequestContext,
    ) -> Result<Arc<ResidentDnsH2Forwarder>, ResidentDnsTransportError> {
        {
            let h2 = time::timeout_at(context.deadline(), self.h2.lock())
                .await
                .map_err(|_| {
                    ResidentDnsTransportError::message("DNS HTTPS state lock deadline expired")
                })?;
            if let Some(forwarder) = h2.current.as_ref() {
                return Ok(Arc::clone(forwarder));
            }
        }
        if !self.h2_retry_ready() {
            return Err(ResidentDnsTransportError::message(
                "DNS HTTPS HTTP/2 retry cooldown is active",
            ));
        }
        let _open_guard = time::timeout_at(context.deadline(), self.h2_open_lock.lock())
            .await
            .map_err(|_| {
                ResidentDnsTransportError::message(
                    "DNS HTTPS HTTP/2 open lock absolute deadline expired",
                )
            })?;
        {
            let h2 = time::timeout_at(context.deadline(), self.h2.lock())
                .await
                .map_err(|_| {
                    ResidentDnsTransportError::message("DNS HTTPS state lock deadline expired")
                })?;
            if let Some(forwarder) = h2.current.as_ref() {
                return Ok(Arc::clone(forwarder));
            }
        }
        if !self.h2_retry_ready() {
            return Err(ResidentDnsTransportError::message(
                "DNS HTTPS HTTP/2 retry cooldown is active",
            ));
        }
        match open_dns_https_h2_forwarder_async(&self.upstream, self.target, self.mark, context)
            .await
        {
            Ok((sender, driver)) => self.install_h2(sender, driver, context).await,
            Err(err) => {
                self.record_h2_failure();
                Err(err)
            }
        }
    }

    async fn install_h2<F>(
        &self,
        sender: h2::client::SendRequest<Bytes>,
        driver: F,
        context: ProxyDnsRequestContext,
    ) -> Result<Arc<ResidentDnsH2Forwarder>, ResidentDnsTransportError>
    where
        F: std::future::Future<Output = Result<(), h2::Error>> + Send + 'static,
    {
        // Pool shutdown and publication share this lock. A handshake finishing
        // after close must never install or spawn a driver.
        let mut h2 = time::timeout_at(context.deadline(), self.h2.lock())
            .await
            .map_err(|_| {
                ResidentDnsTransportError::message("DNS HTTPS install deadline expired")
            })?;
        if self.h2_permits.is_closed() {
            return Err(ResidentDnsTransportError::message(
                "DNS HTTPS pool is closed",
            ));
        }
        h2.reap();
        let driver_abort = h2.drivers.spawn(driver);
        let connection = Arc::new(ResidentDnsH2Forwarder {
            sender,
            driver_abort,
        });
        h2.current = Some(Arc::clone(&connection));
        self.record_h2_success();
        Ok(connection)
    }

    async fn invalidate_h2(
        &self,
        failed: &Arc<ResidentDnsH2Forwarder>,
        context: ProxyDnsRequestContext,
    ) {
        // Failure cleanup must not wait behind a replacement's network handshake.
        let Ok(mut h2) = time::timeout_at(context.deadline(), self.h2.lock()).await else {
            return;
        };
        if h2
            .current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, failed))
        {
            h2.current.take();
            self.record_h2_failure();
        }
        // Each in-flight request keeps its physical connection alive. In
        // particular, GOAWAY must not abort streams already accepted by it.
    }

    fn h2_retry_ready(&self) -> bool {
        self.h2_recovery
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .should_attempt(std::time::Instant::now())
    }

    fn record_h2_failure(&self) {
        self.h2_recovery
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record_failure(std::time::Instant::now(), DNS_HTTPS_H2_RETRY_COOLDOWN);
    }

    fn record_h2_success(&self) {
        self.h2_recovery
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record_success();
    }
}

async fn open_dns_https_tls_stream_async(
    upstream: &ResidentDnsUpstream,
    stream: TokioTcpStream,
    context: ProxyDnsRequestContext,
) -> Result<ResidentDnsTlsStream, String> {
    open_dns_tls_with_alpn(upstream, stream, &["http/1.1"], context).await
}

async fn open_dns_https_h2_forwarder_async(
    upstream: &ResidentDnsUpstream,
    target: SocketAddr,
    mark: u32,
    context: ProxyDnsRequestContext,
) -> Result<
    (
        h2::client::SendRequest<Bytes>,
        h2::client::Connection<ResidentDnsTlsStream, Bytes>,
    ),
    ResidentDnsTransportError,
> {
    let stream = open_dns_tcp_stream_with_context_async(upstream, target, mark, context)
        .await
        .map_err(ResidentDnsTransportError::proxy)?;
    let tls = open_dns_https_h2_tls_stream_async(upstream, stream, context)
        .await
        .map_err(ResidentDnsTransportError::message)?;
    let (sender, connection) = time::timeout_at(context.deadline(), h2::client::handshake(tls))
        .await
        .map_err(|_| ResidentDnsTransportError::message("DNS HTTPS HTTP/2 handshake timeout"))?
        .map_err(|err| {
            ResidentDnsTransportError::message(format!(
                "create DNS HTTPS HTTP/2 client for upstream {} {}: {err}",
                upstream.tag, upstream.target.authority
            ))
        })?;
    Ok((sender, connection))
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
}

impl DnsH2ExchangeError {
    fn transport(context: &str, error: h2::Error) -> Self {
        Self {
            detail: format!("{context}: {error}"),
            connection: error.is_io() || error.is_go_away(),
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
            .map(|value| value.as_bytes().to_vec())
            .unwrap_or_default();
        validate_doh_response(status.as_u16(), status.as_str(), &content_type)
            .map_err(|err| err.to_string())?;
        let mut body = response.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|err| {
                DnsH2ExchangeError::transport("receive DoH HTTP/2 response body", err)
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
        restore_dns_response_id(payload, &out).map_err(DnsH2ExchangeError::from)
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
pub(super) mod tests;

#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "tls_https/h2_lifecycle_tests.rs"]
mod h2_lifecycle_tests;
