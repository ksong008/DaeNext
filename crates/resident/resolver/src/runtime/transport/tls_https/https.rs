use super::*;

impl ResidentDnsHttpsForwarder {
    pub(super) async fn exchange(
        &self,
        payload: &[u8],
        context: ProxyDnsRequestContext,
    ) -> Result<Vec<u8>, ResidentDnsTransportError> {
        let mut h2_error = None;
        if self.h2_retry_ready() {
            match self.exchange_h2(payload, context).await {
                Ok(response) => return Ok(response),
                Err(err) => {
                    exchanges::charge(None, false)?;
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
            Err(first_err) => {
                exchanges::charge(None, false)?;
                self.exchange_http1_once(payload, false, context)
                    .await
                    .map_err(|retry_err| {
                        ResidentDnsTransportError::combined_attempts(
                            "DNS HTTPS HTTP/1.1 pooled forwarder retry",
                            first_err,
                            retry_err,
                        )
                    })
            }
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

    pub(super) async fn exchange_h2(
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
        let timeouts = &connection.consecutive_timeouts;
        let expired = result.is_err() && time::Instant::now() >= context.deadline();
        if !expired {
            timeouts.store(0, std::sync::atomic::Ordering::Relaxed);
        }
        if result.as_ref().is_err_and(|error| error.is_connection())
            || (expired && timeouts.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 2)
        {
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
        match open_dns_https_h2_forwarder_async(
            &self.upstream,
            self.target,
            self.mark,
            budget::handshake(context),
        )
        .await
        {
            Ok((sender, driver)) => self.install_driver(sender, driver, context, None).await,
            Err(err) => {
                self.record_h2_failure();
                Err(err)
            }
        }
    }

    #[cfg(all(test, feature = "dns-runtime-tests"))]
    pub(super) async fn install_h2<F>(
        &self,
        sender: h2::client::SendRequest<Bytes>,
        driver: F,
        context: ProxyDnsRequestContext,
    ) -> Result<Arc<ResidentDnsH2Forwarder>, ResidentDnsTransportError>
    where
        F: std::future::Future<Output = Result<(), h2::Error>> + Send + 'static,
    {
        self.install_driver(sender, driver, context, None).await
    }

    pub(super) async fn install_driver<F>(
        &self,
        sender: h2::client::SendRequest<Bytes>,
        driver: F,
        context: ProxyDnsRequestContext,
        activity: Option<
            tokio::sync::watch::Sender<crate::runtime::transport::tls_https::ProxyActivity>,
        >,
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
            activity,
            consecutive_timeouts: Default::default(),
        });
        h2.current = Some(Arc::clone(&connection));
        self.record_h2_success();
        Ok(connection)
    }

    pub(super) async fn invalidate_h2(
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

    pub(super) fn h2_retry_ready(&self) -> bool {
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
    open_dns_boring_tls_stream_async(upstream, stream, &["http/1.1"], context).await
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
