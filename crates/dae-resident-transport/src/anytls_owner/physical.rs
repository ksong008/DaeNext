use super::*;

pub(super) async fn run_anytls_physical(
    initial: AnyTlsAcquireCommand,
    instance_id: u64,
    initial_padding_scheme: Arc<AnyTlsPaddingScheme>,
    mut commands: mpsc::Receiver<AnyTlsPhysicalCommand>,
    events: mpsc::Sender<AnyTlsPhysicalEvent>,
    resources: AnyTlsOwnerResourceProfile,
    metrics: Arc<AnyTlsOwnerMetrics>,
) {
    let build = build_anytls_physical(&initial.binding, initial.deadline).await;
    metrics.active_builds.fetch_sub(1, Ordering::Relaxed);
    let (mut client, tls_underlay) = match build {
        Ok(opened) => opened,
        Err(error) => {
            metrics
                .cumulative_build_failures
                .fetch_add(1, Ordering::Relaxed);
            let _ = initial
                .response
                .send(Err(AnyTlsAcquireFailure::Terminal(error)));
            return;
        }
    };
    let _physical_guard = AnyTlsPhysicalMetricGuard::new(Arc::clone(&metrics));
    let mut allocator = AnyTlsSidAllocator::new();
    let mut frame_reader = AnyTlsFrameReader::default();
    let mut padding = AnyTlsPhysicalPadding::new(
        initial_padding_scheme,
        initial.key,
        instance_id,
        events.clone(),
        Arc::clone(&metrics),
    );
    let opened = open_anytls_logical_stream(
        &mut client,
        &mut frame_reader,
        &mut allocator,
        &mut padding,
        initial.target,
        initial.initial_payload,
        initial.deadline,
        false,
        instance_id,
        tls_underlay,
        resources,
        Arc::clone(&metrics),
    )
    .await;
    let (lease, mut owner_stream, sid) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            let _ = initial
                .response
                .send(Err(AnyTlsAcquireFailure::Terminal(error)));
            client.shutdown().await;
            return;
        }
    };
    if initial.response.send(Ok(lease)).is_err() {
        let _ = owner_stream.shutdown().await;
    }
    let _ = events
        .send(AnyTlsPhysicalEvent::Active {
            key: initial.key,
            instance_id,
        })
        .await;

    let mut current_sid = sid;
    loop {
        if run_anytls_active_stream(
            &mut client,
            &mut frame_reader,
            &mut owner_stream,
            current_sid,
            &mut allocator,
            &mut padding,
            &mut commands,
            resources,
            &metrics,
        )
        .await
        .is_err()
        {
            break;
        }
        // Propagate EOF even when the peer does not reply to our FIN.
        let _ = owner_stream.shutdown().await;
        allocator.retire(current_sid, resources);
        padding.release_idle_buffers();
        frame_reader.release_idle_buffer();
        let idle_since = Instant::now();
        let _ = events
            .send(AnyTlsPhysicalEvent::Idle {
                key: initial.key,
                instance_id,
            })
            .await;
        let next = wait_anytls_idle_command(
            &mut client,
            &mut frame_reader,
            &mut commands,
            &mut allocator,
            &mut padding,
            idle_since,
            resources,
            &metrics,
        )
        .await;
        let Some((target, initial_payload, deadline, response)) = next else {
            break;
        };
        let opened = open_anytls_logical_stream(
            &mut client,
            &mut frame_reader,
            &mut allocator,
            &mut padding,
            target,
            initial_payload,
            deadline,
            true,
            instance_id,
            tls_underlay,
            resources,
            Arc::clone(&metrics),
        )
        .await;
        match opened {
            Ok((lease, stream, next_sid)) => {
                owner_stream = stream;
                current_sid = next_sid;
                if response.send(Ok(lease)).is_err() {
                    let _ = owner_stream.shutdown().await;
                }
                let _ = events
                    .send(AnyTlsPhysicalEvent::Active {
                        key: initial.key,
                        instance_id,
                    })
                    .await;
            }
            Err(error) => {
                let _ = response.send(Err(AnyTlsAcquireFailure::Retry(error)));
                break;
            }
        }
    }
    client.shutdown().await;
}

async fn build_anytls_physical(
    binding: &ResidentProxyBinding,
    deadline: AbsoluteDeadline,
) -> Result<(AsyncResidentTlsClient, &'static str), String> {
    let proxy = binding.plan();
    if !matches!(
        &proxy.handler,
        ResidentProxyProtocolPlan::AnyTlsTcpTls { .. }
    ) {
        return Err("AnyTLS owner received non-AnyTLS credentials".to_owned());
    }
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "AnyTLS physical connect deadline elapsed".to_owned())?;
    let mut client = time::timeout(
        remaining,
        open_async_resident_tls_client_with_binding(binding, proxy.mptcp),
    )
    .await
    .map_err(|_| "AnyTLS physical TLS connect deadline elapsed".to_owned())??;
    let auth = match &proxy.handler {
        ResidentProxyProtocolPlan::AnyTlsTcpTls { auth } => auth,
        _ => unreachable!(),
    };
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "AnyTLS auth deadline elapsed".to_owned())?;
    time::timeout(
        remaining,
        client.write_plain_all(
            &anytls_link::handshake_auth_bytes(auth),
            "write AnyTLS auth handshake",
        ),
    )
    .await
    .map_err(|_| "AnyTLS auth deadline elapsed".to_owned())??;
    let tls_underlay = async_resident_tls_underlay_name(&client);
    Ok((client, tls_underlay))
}
