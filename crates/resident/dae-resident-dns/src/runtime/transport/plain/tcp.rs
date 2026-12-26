use super::*;

impl ResidentDnsTcpForwarder {
    pub async fn exchange(
        &self,
        payload: &[u8],
        context: ProxyDnsRequestContext,
    ) -> Result<Vec<u8>, ProxyDnsRequestError> {
        let mut first_error = None;
        for _ in 0..2 {
            context.ensure(ProxyDnsRequestStage::Retry)?;
            let connection = self.connection(context).await?;
            match connection.exchange(payload, context).await {
                Ok(response) => return Ok(response),
                // Retrying shares this absolute deadline. Preserve the stage
                // that timed out before the owner lookup can replace it.
                Err(error) if error.failure() == ProxyDnsRequestFailure::Deadline => {
                    return Err(error);
                }
                Err(error) => {
                    first_error.get_or_insert_with(|| error.clone());
                    if error.failure() == ProxyDnsRequestFailure::Capacity {
                        connection.wait_for_capacity(context).await?;
                    } else {
                        self.reap_closed_connections(context).await?;
                    }
                }
            }
        }
        Err(first_error.unwrap_or_else(|| {
            ProxyDnsRequestError::new(
                ProxyDnsRequestStage::Retry,
                ProxyDnsRequestFailure::Protocol,
                "DNS TCP multiplex retry ended without a recorded failure",
            )
        }))
    }

    async fn connection(
        &self,
        context: ProxyDnsRequestContext,
    ) -> Result<ResidentDnsTcpMultiplexHandle, ProxyDnsRequestError> {
        loop {
            if self.closing.load(std::sync::atomic::Ordering::Acquire) {
                return Err(ProxyDnsRequestError::new(
                    ProxyDnsRequestStage::OwnerAcquire,
                    ProxyDnsRequestFailure::Cancelled,
                    "DNS TCP multiplex forwarder is closing",
                ));
            }
            self.reap_closed_connections(context).await?;
            if let Some(handle) = self.select_connection(true).await {
                return Ok(handle);
            }
            let open_guard = context
                .run(
                    ProxyDnsRequestStage::OwnerAcquire,
                    ProxyDnsRequestFailure::Cancelled,
                    async { Ok::<_, std::convert::Infallible>(self.open_lock.lock().await) },
                )
                .await?;
            if self.closing.load(std::sync::atomic::Ordering::Acquire) {
                return Err(ProxyDnsRequestError::new(
                    ProxyDnsRequestStage::OwnerAcquire,
                    ProxyDnsRequestFailure::Cancelled,
                    "DNS TCP multiplex forwarder is closing",
                ));
            }
            self.reap_closed_connections(context).await?;
            if let Some(handle) = self.select_connection(true).await {
                return Ok(handle);
            }
            let active_connections = self
                .connections
                .lock()
                .await
                .iter()
                .filter(|connection| !connection.handle.is_closed())
                .count();
            if active_connections < self.connection_limit {
                let (handle, actor) = self.open_connection(context).await?;
                return self.install_connection(handle, actor, context).await;
            }
            let waiting = self.select_connection(false).await.ok_or_else(|| {
                ProxyDnsRequestError::new(
                    ProxyDnsRequestStage::OwnerAcquire,
                    ProxyDnsRequestFailure::Network,
                    "DNS TCP multiplex pool has no live connection",
                )
            })?;
            drop(open_guard);
            waiting.wait_for_capacity(context).await?;
        }
    }

    pub(super) async fn install_connection(
        &self,
        handle: ResidentDnsTcpMultiplexHandle,
        actor: crate::proxy_transport::ResidentDnsProxyFuture<'static, Result<(), String>>,
        context: ProxyDnsRequestContext,
    ) -> Result<ResidentDnsTcpMultiplexHandle, ProxyDnsRequestError> {
        let mut connections = context
            .run(
                ProxyDnsRequestStage::OwnerAcquire,
                ProxyDnsRequestFailure::Cancelled,
                async { Ok::<_, std::convert::Infallible>(self.connections.lock().await) },
            )
            .await?;
        if self.closing.load(std::sync::atomic::Ordering::Acquire) {
            return Err(ProxyDnsRequestError::new(
                ProxyDnsRequestStage::OwnerAcquire,
                ProxyDnsRequestFailure::Cancelled,
                "DNS TCP multiplex forwarder closed during open",
            ));
        }
        let task = tokio::spawn(actor);
        connections.push(ResidentDnsTcpMultiplexConnection {
            handle: handle.clone(),
            task,
        });
        Ok(handle)
    }

    pub(super) async fn open_connection(
        &self,
        context: ProxyDnsRequestContext,
    ) -> Result<
        (
            ResidentDnsTcpMultiplexHandle,
            crate::proxy_transport::ResidentDnsProxyFuture<'static, Result<(), String>>,
        ),
        ProxyDnsRequestError,
    > {
        let context = budget::handshake(context);
        let tls = matches!(self.upstream.scheme, ResidentDnsUpstreamScheme::Tls);
        let (handle, registration) = ResidentDnsTcpMultiplexHandle::new(self.request_limit);
        let actor: crate::proxy_transport::ResidentDnsProxyFuture<'static, Result<(), String>> =
            match &self.connection_kind {
                ResidentDnsTcpConnectionKind::Direct => {
                    let stream = open_dns_tcp_stream_with_context_async(
                        &self.upstream,
                        self.target,
                        self.mark,
                        context,
                    )
                    .await?;
                    if tls {
                        let stream = super::super::tls_https::open_dns_tls_stream_async(
                            &self.upstream,
                            stream,
                            context,
                        )
                        .await
                        .map_err(|e| {
                            ProxyDnsRequestError::new(
                                ProxyDnsRequestStage::Authenticate,
                                ProxyDnsRequestFailure::Network,
                                e,
                            )
                        })?;
                        Box::pin(registration.run_tls(stream))
                    } else {
                        Box::pin(registration.run(stream))
                    }
                }
                ResidentDnsTcpConnectionKind::Proxy { binding, transport } => {
                    let binding = binding.clone();
                    let transport = Arc::clone(transport);
                    let target = self.target.to_string();
                    let upstream = self.upstream.clone();
                    let lease = budget::current();
                    Box::pin(async move {
                        run_resident_proxy_dns_tcp_connection(
                            transport.as_ref(),
                            binding,
                            target,
                            true,
                            Vec::new(),
                            if tls {
                                upstream.target.host.clone()
                            } else {
                                String::new()
                            },
                            context,
                            time::Instant::now() + RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE,
                            |stream| async move {
                                let outcome = if tls {
                                    let tls = super::super::tls_https::open_dns_tls_stream_async(
                                        &upstream, stream, context,
                                    )
                                    .await
                                    .map_err(|e| {
                                        ProxyDnsRequestError::new(
                                            ProxyDnsRequestStage::Authenticate,
                                            ProxyDnsRequestFailure::Network,
                                            e,
                                        )
                                    })?;
                                    drop(lease);
                                    registration.run_tls(tls).await
                                } else {
                                    drop(lease);
                                    registration.run(stream).await
                                };
                                outcome.map_err(|error| {
                                    ProxyDnsRequestError::new(
                                        ProxyDnsRequestStage::Read,
                                        ProxyDnsRequestFailure::Network,
                                        error,
                                    )
                                })
                            },
                        )
                        .await
                        .map_err(|error| error.to_string())
                    })
                }
            };
        Ok((handle, actor))
    }

    async fn select_connection(
        &self,
        require_capacity: bool,
    ) -> Option<ResidentDnsTcpMultiplexHandle> {
        self.connections
            .lock()
            .await
            .iter()
            .filter(|connection| !connection.handle.is_closed())
            .filter(|connection| !require_capacity || connection.handle.has_capacity())
            .min_by_key(|connection| connection.handle.pending())
            .map(|connection| connection.handle.clone())
    }

    pub(super) async fn reap_closed_connections(
        &self,
        context: ProxyDnsRequestContext,
    ) -> Result<(), ProxyDnsRequestError> {
        // Keep each handle in the registry across awaits. Cancelling a caller
        // cannot detach a batch of retired actors or lose their join results.
        let mut connections = context
            .run(
                ProxyDnsRequestStage::Cleanup,
                ProxyDnsRequestFailure::Cancelled,
                async { Ok::<_, std::convert::Infallible>(self.connections.lock().await) },
            )
            .await?;
        let mut index = 0;
        while index < connections.len() {
            let connection = &mut connections[index];
            if !connection.handle.is_closed() && !connection.task.is_finished() {
                index += 1;
                continue;
            }
            connection.handle.close();
            match time::timeout_at(context.deadline(), &mut connection.task).await {
                Ok(result) => {
                    if matches!(result, Ok(Err(_)))
                        || result.is_err_and(|error| !error.is_cancelled())
                    {
                        self.task_failures
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    connections.swap_remove(index);
                }
                Err(_) => {
                    connection.task.abort();
                    return Err(ProxyDnsRequestError::deadline(
                        ProxyDnsRequestStage::Cleanup,
                    ));
                }
            }
        }
        Ok(())
    }
}
