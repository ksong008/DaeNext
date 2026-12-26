use super::*;

#[allow(clippy::too_many_arguments, clippy::result_large_err)] // Error owns endpoint cleanup.
pub(super) async fn build_hysteria2_transport(
    key: Hysteria2OwnerKey,
    binding: ResidentProxyBinding,
    caller: QuicEndpointCallerClass,
    deadline: AbsoluteDeadline,
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    resources: Hysteria2OwnerResourceProfile,
    cancellation: OwnerCancellationSignal,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) -> Result<(Hysteria2SharedTransport, Hysteria2AuthenticatedSession), Hysteria2OwnerBuildError> {
    let proxy = binding.plan();
    let vless_carrier =
        proxy
            .vless_hysteria
            .as_ref()
            .map(|vless| ResidentProxyProtocolPlan::Hysteria2QuicTcp {
                auth: vless.auth.clone(),
                tls_identity: vless.tls.clone(),
                max_tx: 0,
                max_rx: 0,
                congestion: Default::default(),
                obfs: dae_resident_model::ResidentHysteria2ObfsPlan::none(),
                port_hop_ports: Vec::new(),
                port_hop_interval: std::time::Duration::ZERO,
            });
    let ResidentProxyProtocolPlan::Hysteria2QuicTcp {
        auth,
        tls_identity,
        max_tx,
        max_rx,
        congestion,
        obfs,
        port_hop_ports,
        port_hop_interval,
    } = vless_carrier.as_ref().unwrap_or(&proxy.handler)
    else {
        return Err(Hysteria2OwnerBuildError::from_failure(
            Hysteria2Failure::new(
                Hysteria2FailureClass::Configuration,
                "hysteria2-owner-shape",
                "Hysteria2 owner received a non-Hysteria2 proxy shape",
            ),
        ));
    };
    let congestion_runtime = Arc::new(
        Hysteria2CongestionRuntime::new(*congestion, *max_tx, *max_rx).map_err(|_| {
            Hysteria2OwnerBuildError::from_failure(Hysteria2Failure::new(
                Hysteria2FailureClass::Configuration,
                "hysteria2-owner-congestion",
                "Hysteria2 congestion configuration is invalid",
            ))
        })?,
    );
    let connected = open_hysteria2_quic_connection_candidates_async(
        Hysteria2QuicConnectionRequest {
            proxy,
            generation: binding.runtime_generation(),
            mark: binding.effective_socket_mark(),
            obfs,
            port_hop_ports,
            port_hop_interval: *port_hop_interval,
            tls_identity,
            congestion: Arc::clone(&congestion_runtime),
            resources,
            port_hopping_metrics: Arc::clone(&metrics.port_hopping),
            caller,
            cancellation: &cancellation,
            session_cache,
        },
        deadline,
    )
    .await
    .map_err(|connection_failure| {
        let (failure, cleanup_endpoint) = connection_failure.into_parts();
        if let Some(endpoint) = cleanup_endpoint {
            Hysteria2OwnerBuildError::from_failure_with_cleanup(failure, endpoint)
        } else {
            Hysteria2OwnerBuildError::from_failure(failure)
        }
    })?;
    let ResidentConnectedQuicEndpoint {
        remote,
        endpoint,
        connection,
    } = connected;
    let remaining = match deadline.remaining_at(Instant::now()) {
        Some(remaining) => remaining,
        None => {
            endpoint.mark_failed();
            endpoint.close(0_u32.into(), b"hysteria2 owner auth deadline elapsed");
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                Hysteria2Failure::new(
                    Hysteria2FailureClass::Deadline,
                    "hysteria2-owner-auth-deadline",
                    "Hysteria2 owner authentication deadline elapsed",
                ),
                endpoint,
            ));
        }
    };
    let cancellation_guard = endpoint.cancellation_guard();
    let auth_result = tokio::select! {
        result = time::timeout(
            remaining,
            authenticate_hysteria2_connection(
                connection.clone(),
                auth,
                congestion_runtime.requested_rx(),
            ),
        ) => result,
        reason = cancellation.cancelled() => {
            endpoint.mark_failed();
            connection.close(0x101_u32.into(), b"hysteria2 owner auth cancelled");
            let failure = match reason {
                dae_runtime_control::OwnerCancellation::GenerationDraining => Hysteria2Failure::new(
                    Hysteria2FailureClass::Draining,
                    "hysteria2-owner-auth-draining",
                    "Hysteria2 owner generation drained during authentication",
                ),
                _ => Hysteria2Failure::new(
                    Hysteria2FailureClass::Cancelled,
                    "hysteria2-owner-auth-cancelled",
                    "Hysteria2 owner authentication was cancelled",
                ),
            };
            cancellation_guard.disarm();
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                failure, endpoint,
            ));
        }
    };
    cancellation_guard.disarm();
    let auth_session = match auth_result {
        Ok(Ok(session)) if session.report().auth_ok => session,
        Ok(Ok(_session)) => {
            endpoint.mark_failed();
            connection.close(0x101_u32.into(), b"hysteria2 owner auth rejected");
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                Hysteria2Failure::new(
                    Hysteria2FailureClass::Http3Authentication,
                    "hysteria2-owner-auth-status",
                    "Hysteria2 owner authentication rejected",
                ),
                endpoint,
            ));
        }
        Ok(Err(_err)) => {
            endpoint.mark_failed();
            connection.close(0x101_u32.into(), b"hysteria2 owner auth failed");
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                Hysteria2Failure::new(
                    Hysteria2FailureClass::Http3Authentication,
                    "hysteria2-owner-auth",
                    "Hysteria2 owner authentication exchange failed",
                ),
                endpoint,
            ));
        }
        Err(_) => {
            endpoint.mark_failed();
            connection.close(0x101_u32.into(), b"hysteria2 owner auth timeout");
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                Hysteria2Failure::new(
                    Hysteria2FailureClass::Deadline,
                    "hysteria2-owner-auth-timeout",
                    "Hysteria2 owner authentication timeout",
                ),
                endpoint,
            ));
        }
    };
    congestion_runtime
        .apply_server_response(auth_session.report().rx_auto, auth_session.report().rx);
    endpoint.mark_ready();
    let auth_report = auth_session.report().clone();
    let congestion = congestion_runtime.negotiation();
    let congestion_observation = metrics.congestion_negotiated(congestion);
    let identity = key.redacted_identity();
    let instance_id = metrics.next_transport_instance();
    Ok((
        Hysteria2SharedTransport {
            demand: Arc::default(),
            instance_id,
            _identity: identity,
            remote,
            endpoint,
            connection,
            auth_report,
            _congestion_observation: congestion_observation,
            leases: Hysteria2LogicalLeaseAdmission::new(
                resources.logical_lease_limit(),
                Arc::clone(&metrics),
            ),
            udp_sessions: Hysteria2UdpSessionManager::new(key.generation, resources, metrics),
        },
        auth_session,
    ))
}
