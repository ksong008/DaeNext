use super::*;

pub(super) async fn run_tuic_transport_reader(
    key: TuicOwnerKey,
    instance_id: u64,
    connection: quinn::Connection,
    udp_associations: Arc<TuicAssociationManager>,
    metrics: Arc<TuicOwnerRegistryMetrics>,
    udp_relay_mode: TuicUdpRelayMode,
    resources: TuicOwnerResourceProfile,
) -> TuicTransportEvent {
    match udp_relay_mode {
        TuicUdpRelayMode::Native => {
            run_tuic_datagram_reader(&connection, &udp_associations, &metrics).await;
        }
        TuicUdpRelayMode::Quic => {
            run_tuic_udp_stream_reader(
                &connection,
                &udp_associations,
                &metrics,
                resources.udp_association_limit(),
            )
            .await;
        }
    }
    TuicTransportEvent::Closed { key, instance_id }
}

async fn run_tuic_datagram_reader(
    connection: &quinn::Connection,
    udp_associations: &TuicAssociationManager,
    metrics: &TuicOwnerRegistryMetrics,
) {
    while let Ok(datagram) = connection.read_datagram().await {
        match decode_tuic_udp_packet(&datagram) {
            Ok(packet) => udp_associations.dispatch(packet, TuicUdpRelayMode::Native),
            Err(_) => {
                metrics
                    .malformed_udp_datagrams
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn run_tuic_udp_stream_reader(
    connection: &quinn::Connection,
    udp_associations: &TuicAssociationManager,
    metrics: &TuicOwnerRegistryMetrics,
    concurrent_stream_limit: usize,
) {
    let mut readers = JoinSet::new();
    let concurrent_stream_limit = concurrent_stream_limit.max(1);
    loop {
        tokio::select! {
            stream = connection.accept_uni(), if readers.len() < concurrent_stream_limit => {
                let Ok(mut stream) = stream else {
                    break;
                };
                readers.spawn(async move {
                    let frame = time::timeout(
                        TUIC_UDP_STREAM_READ_TIMEOUT,
                        stream.read_to_end(TUIC_MAX_UDP_STREAM_FRAME_LEN),
                    )
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
                    decode_tuic_udp_stream_packet(&frame).map_err(|_| ())
                });
            }
            completed = readers.join_next(), if !readers.is_empty() => {
                match completed {
                    Some(Ok(Ok(packet))) => {
                        udp_associations.dispatch(packet, TuicUdpRelayMode::Quic);
                    }
                    Some(_) => {
                        metrics.malformed_udp_streams.fetch_add(1, Ordering::Relaxed);
                    }
                    None => break,
                }
            }
            _ = connection.closed() => break,
        }
    }
    readers.abort_all();
    while readers.join_next().await.is_some() {}
}

pub(super) async fn run_tuic_control_writer(
    connection: quinn::Connection,
    mut receiver: mpsc::Receiver<u16>,
    leases: Arc<TuicLogicalLeaseAdmission>,
    associations: Arc<TuicAssociationManager>,
    metrics: Arc<TuicOwnerRegistryMetrics>,
) {
    let heartbeat_interval =
        std::time::Duration::from_secs(dae_outbound_quic::tuic::DEFAULT_TUIC_KEEPALIVE_SECS);
    let mut heartbeat = time::interval(heartbeat_interval);
    let mut consecutive_heartbeat_failures = 0_u32;
    heartbeat.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    loop {
        tokio::select! {
            association_id = receiver.recv() => {
                let Some(association_id) = association_id else {
                    break;
                };
                if send_tuic_dissociate(&connection, association_id).await.is_err() {
                    // A single failed dissociate only affects this UDP
                    // association; the server reaps it via its own idle
                    // timeout. Closing the QUIC connection here would
                    // cascade the failure onto all unrelated streams, so
                    // degrade instead and keep the control writer alive.
                    metrics.dissociate_failures.fetch_add(1, Ordering::Relaxed);
                } else {
                    metrics.dissociate_commands.fetch_add(1, Ordering::Relaxed);
                }
            }
            _ = heartbeat.tick() => {
                if leases.active() == 0 && associations.active_associations() == 0 {
                    continue;
                }
                match connection.send_datagram(Bytes::copy_from_slice(&build_tuic_heartbeat_frame())) {
                    Ok(()) => {
                        metrics.heartbeat_commands.fetch_add(1, Ordering::Relaxed);
                        consecutive_heartbeat_failures = 0;
                    }
                    Err(_) => {
                        metrics.heartbeat_failures.fetch_add(1, Ordering::Relaxed);
                        consecutive_heartbeat_failures =
                            consecutive_heartbeat_failures.saturating_add(1);
                        if consecutive_heartbeat_failures >= TUIC_HEARTBEAT_FAILURE_LIMIT {
                            // Only tear the control writer down after repeated
                            // failures; a single transient datagram error must
                            // not cascade into a shared-connection close via
                            // ControlStopped -> owner retirement.
                            break;
                        }
                    }
                }
            }
            _ = connection.closed() => break,
        }
    }
}

async fn send_tuic_dissociate(
    connection: &quinn::Connection,
    association_id: u16,
) -> Result<(), String> {
    let write = async {
        let mut stream = connection
            .open_uni()
            .await
            .map_err(|err| format!("open TUIC dissociate stream: {err}"))?;
        stream
            .write_all(&build_tuic_dissociate_frame(association_id))
            .await
            .map_err(|err| format!("write TUIC dissociate stream: {err}"))?;
        stream
            .finish()
            .map_err(|err| format!("finish TUIC dissociate stream: {err}"))?;
        Ok::<(), String>(())
    };
    time::timeout(RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, write)
        .await
        .map_err(|_| "TUIC dissociate stream deadline elapsed".to_owned())?
}
