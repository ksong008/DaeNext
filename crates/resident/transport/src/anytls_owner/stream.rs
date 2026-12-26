use super::*;

use super::padding::{flush_anytls_physical, observe_anytls_server_settings};

#[allow(clippy::too_many_arguments)]
pub(super) async fn open_anytls_logical_stream(
    client: &mut AsyncResidentTlsClient,
    frame_reader: &mut AnyTlsFrameReader,
    allocator: &mut AnyTlsSidAllocator,
    padding: &mut AnyTlsPhysicalPadding,
    target: String,
    initial_payload: Option<AnyTlsInitialPayload>,
    deadline: AbsoluteDeadline,
    reused: bool,
    instance_id: u64,
    tls_underlay: &'static str,
    resources: AnyTlsOwnerResourceProfile,
    metrics: Arc<AnyTlsOwnerMetrics>,
) -> Result<(AnyTlsLogicalStreamLease, DuplexStream, u32), String> {
    let sid = allocator.allocate(resources)?;
    metrics
        .cumulative_sid_allocations
        .fetch_add(1, Ordering::Relaxed);
    let settings = padding.settings_bytes();
    write_anytls_frame_until(
        padding,
        client,
        anytls_contract::CMD_SETTINGS,
        sid,
        &settings,
        "write AnyTLS settings",
        deadline,
    )
    .await?;
    write_anytls_frame_until(
        padding,
        client,
        anytls_contract::CMD_SYN,
        sid,
        &[],
        "write AnyTLS SYN",
        deadline,
    )
    .await?;
    let target_addr = anytls_link::socks_addr(&target)
        .map_err(|error| format!("build AnyTLS target address: {error}"))?;
    write_anytls_frame_until(
        padding,
        client,
        anytls_contract::CMD_PSH,
        sid,
        &target_addr,
        "write AnyTLS target",
        deadline,
    )
    .await?;
    if let Some(initial_payload) = initial_payload.as_ref() {
        write_anytls_frame_until(
            padding,
            client,
            anytls_contract::CMD_PSH,
            sid,
            initial_payload.as_ref(),
            "write AnyTLS initial logical payload",
            deadline,
        )
        .await?;
    }
    let pending_response = wait_anytls_synack_until(
        client,
        frame_reader,
        sid,
        allocator,
        padding,
        resources,
        deadline,
        &metrics,
    )
    .await?;
    let charged_buffer_bytes = resources.logical_buffer_bytes().saturating_mul(2);
    let (caller, mut owner) = tokio::io::duplex(resources.logical_buffer_bytes());
    if !pending_response.is_empty() {
        let remaining = deadline.remaining_at(Instant::now()).ok_or_else(|| {
            "buffer AnyTLS response received before SYNACK deadline elapsed".to_owned()
        })?;
        time::timeout(remaining, owner.write_all(&pending_response))
            .await
            .map_err(|_| {
                "buffer AnyTLS response received before SYNACK deadline elapsed".to_owned()
            })?
            .map_err(|error| format!("buffer AnyTLS response received before SYNACK: {error}"))?;
    }
    metrics.logical_opened(charged_buffer_bytes);
    Ok((
        AnyTlsLogicalStreamLease {
            stream: caller,
            sid,
            physical_instance_id: instance_id,
            reused,
            tls_underlay,
            charged_buffer_bytes,
            metrics,
        },
        owner,
        sid,
    ))
}

async fn write_anytls_frame_until(
    padding: &mut AnyTlsPhysicalPadding,
    client: &mut AsyncResidentTlsClient,
    cmd: u8,
    sid: u32,
    data: &[u8],
    label: &str,
    deadline: AbsoluteDeadline,
) -> Result<(), String> {
    padding
        .write_frame(client, cmd, sid, data, label, Some(deadline))
        .await
}

#[allow(clippy::too_many_arguments)]
async fn wait_anytls_synack_until(
    client: &mut AsyncResidentTlsClient,
    frame_reader: &mut AnyTlsFrameReader,
    sid: u32,
    allocator: &mut AnyTlsSidAllocator,
    padding: &mut AnyTlsPhysicalPadding,
    resources: AnyTlsOwnerResourceProfile,
    deadline: AbsoluteDeadline,
    metrics: &AnyTlsOwnerMetrics,
) -> Result<Vec<u8>, String> {
    let mut pending_response = Vec::new();
    loop {
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "wait AnyTLS SYNACK absolute deadline elapsed".to_owned())?;
        let frame = time::timeout(remaining, frame_reader.read_frame(client))
            .await
            .map_err(|_| "wait AnyTLS SYNACK absolute deadline elapsed".to_owned())??;
        match frame.cmd {
            anytls_contract::CMD_SYNACK if frame.sid == sid && frame.data.is_empty() => {
                return Ok(pending_response);
            }
            anytls_contract::CMD_SYNACK if frame.sid == sid => {
                return Err(format!(
                    "AnyTLS SYNACK rejected logical stream: {} bytes",
                    frame.data.len()
                ));
            }
            anytls_contract::CMD_HEART_REQUEST => {
                write_anytls_frame_until(
                    padding,
                    client,
                    anytls_contract::CMD_HEART_RESPONSE,
                    frame.sid,
                    &[],
                    "write AnyTLS heartbeat response",
                    deadline,
                )
                .await?;
            }
            anytls_contract::CMD_SERVER_SETTINGS => {
                observe_anytls_server_settings(&frame.data, metrics);
            }
            anytls_contract::CMD_UPDATE_PADDING if !frame.data.is_empty() => {
                padding.observe_update(&frame.data).await;
            }
            anytls_contract::CMD_WASTE
            | anytls_contract::CMD_UPDATE_PADDING
            | anytls_contract::CMD_HEART_RESPONSE => {}
            anytls_contract::CMD_PSH | anytls_contract::CMD_FIN
                if allocator.is_quarantined(frame.sid, resources) =>
            {
                metrics.late_frames.fetch_add(1, Ordering::Relaxed);
            }
            anytls_contract::CMD_ALERT => {
                return Err(format!(
                    "AnyTLS alert before SYNACK: {} bytes",
                    frame.data.len()
                ));
            }
            anytls_contract::CMD_PSH if frame.sid == sid => {
                let next_len = pending_response.len().saturating_add(frame.data.len());
                if next_len > resources.logical_buffer_bytes() {
                    return Err(format!(
                        "AnyTLS response before SYNACK exceeds the logical buffer budget: {} > {} bytes",
                        next_len,
                        resources.logical_buffer_bytes()
                    ));
                }
                pending_response.extend_from_slice(&frame.data);
            }
            anytls_contract::CMD_FIN if frame.sid == sid => {
                return Err("AnyTLS logical stream closed before SYNACK".to_owned());
            }
            anytls_contract::CMD_PSH | anytls_contract::CMD_FIN => {
                metrics.unknown_frames.fetch_add(1, Ordering::Relaxed);
            }
            anytls_contract::CMD_SYNACK => {}
            command => return Err(format!("invalid AnyTLS command before SYNACK: {command}")),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_anytls_active_stream(
    client: &mut AsyncResidentTlsClient,
    frame_reader: &mut AnyTlsFrameReader,
    logical: &mut DuplexStream,
    sid: u32,
    allocator: &mut AnyTlsSidAllocator,
    padding: &mut AnyTlsPhysicalPadding,
    commands: &mut mpsc::Receiver<AnyTlsPhysicalCommand>,
    resources: AnyTlsOwnerResourceProfile,
    metrics: &AnyTlsOwnerMetrics,
) -> Result<(), String> {
    enum WriterCommand {
        HeartbeatResponse { sid: u32 },
    }

    let padding_updates = padding.update_observer();
    let (mut client_read, mut client_write) = tokio::io::split(&mut *client);
    let (mut logical_read, mut logical_write) = tokio::io::split(&mut *logical);
    let (writer_commands, mut writer_command_receiver) =
        mpsc::channel(resources.physical_control_queue_depth().max(1));

    let writer = async {
        let mut buffer = crate::RelayReadBuffer::new(RESIDENT_ANYTLS_RELAY_BUFFER_SIZE);
        let mut pending_flush_bytes = 0_usize;
        let mut pending_flush_deadline = None;
        loop {
            tokio::select! {
                biased;
                command = writer_command_receiver.recv() => match command {
                    Some(WriterCommand::HeartbeatResponse { sid }) => {
                        padding.write_frame(
                            &mut client_write,
                            anytls_contract::CMD_HEART_RESPONSE,
                            sid,
                            &[],
                            "write AnyTLS heartbeat response",
                            None,
                        ).await?;
                        pending_flush_bytes = 0;
                        pending_flush_deadline = None;
                    }
                    None => return Ok::<(), String>(()),
                },
                read = buffer.read(&mut logical_read) => match read {
                    Ok(0) => {
                        padding.write_frame(
                            &mut client_write,
                            anytls_contract::CMD_FIN,
                            sid,
                            &[],
                            "write AnyTLS FIN",
                            None,
                        ).await?;
                        return Ok(());
                    }
                    Ok(read) => {
                        padding.write_frame_coalesced(
                            &mut client_write,
                            anytls_contract::CMD_PSH,
                            sid,
                            buffer.bytes(read),
                            "write AnyTLS logical payload",
                        ).await?;
                        if pending_flush_bytes == 0 {
                            pending_flush_deadline = Some(Instant::now() + ANYTLS_DATA_FLUSH_DELAY);
                        }
                        pending_flush_bytes = pending_flush_bytes.saturating_add(read);
                        if pending_flush_bytes >= ANYTLS_DATA_FLUSH_BYTES {
                            flush_anytls_physical(
                                &mut client_write,
                                "flush AnyTLS logical payload",
                                None,
                            ).await?;
                            pending_flush_bytes = 0;
                            pending_flush_deadline = None;
                        }
                    }
                    Err(error) => return Err(format!("read AnyTLS logical stream: {error}")),
                },
                _ = time::sleep_until(time::Instant::from_std(
                    pending_flush_deadline.unwrap_or_else(Instant::now),
                )), if pending_flush_deadline.is_some() => {
                    flush_anytls_physical(
                        &mut client_write,
                        "flush AnyTLS logical payload",
                        None,
                    ).await?;
                    pending_flush_bytes = 0;
                    pending_flush_deadline = None;
                },
            }
        }
    };

    let reader = async {
        let mut frame_data = BytesMut::with_capacity(16 * 1024);
        loop {
            let (cmd, frame_sid) = frame_reader
                .read_into(&mut client_read, &mut frame_data)
                .await?;
            match cmd {
                anytls_contract::CMD_PSH if frame_sid == sid => {
                    if !frame_data.is_empty() {
                        logical_write
                            .write_all(&frame_data)
                            .await
                            .map_err(|error| format!("write AnyTLS logical response: {error}"))?;
                    }
                }
                anytls_contract::CMD_FIN if frame_sid == sid => {
                    let _ = logical_write.shutdown().await;
                    return Ok::<(), String>(());
                }
                anytls_contract::CMD_HEART_REQUEST => {
                    writer_commands
                        .send(WriterCommand::HeartbeatResponse { sid: frame_sid })
                        .await
                        .map_err(|_| {
                            "AnyTLS physical writer closed before heartbeat response".to_owned()
                        })?;
                }
                anytls_contract::CMD_SERVER_SETTINGS => {
                    observe_anytls_server_settings(&frame_data, metrics);
                }
                anytls_contract::CMD_UPDATE_PADDING if !frame_data.is_empty() => {
                    padding_updates.observe(&frame_data).await;
                }
                anytls_contract::CMD_WASTE
                | anytls_contract::CMD_UPDATE_PADDING
                | anytls_contract::CMD_HEART_RESPONSE => {}
                anytls_contract::CMD_PSH | anytls_contract::CMD_FIN
                    if allocator.is_quarantined(frame_sid, resources) =>
                {
                    metrics.late_frames.fetch_add(1, Ordering::Relaxed);
                }
                anytls_contract::CMD_ALERT => {
                    return Err(format!(
                        "AnyTLS alert frame: sid={} len={}",
                        frame_sid,
                        frame_data.len()
                    ));
                }
                anytls_contract::CMD_PSH | anytls_contract::CMD_FIN => {
                    metrics.unknown_frames.fetch_add(1, Ordering::Relaxed);
                }
                anytls_contract::CMD_SYNACK => {}
                command => return Err(format!("invalid AnyTLS command: {command}")),
            }
        }
    };

    tokio::pin!(writer);
    tokio::pin!(reader);
    let close_deadline = time::sleep(ANYTLS_LOCAL_CLOSE_DRAIN_TIMEOUT);
    tokio::pin!(close_deadline);
    let mut writer_done = false;
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(AnyTlsPhysicalCommand::Close) | None =>
                    return Err("AnyTLS physical owner is closing".to_owned()),
                Some(AnyTlsPhysicalCommand::Open { response, .. }) => {
                    let _ = response.send(Err(AnyTlsAcquireFailure::Retry(
                        "AnyTLS physical session is already active".to_owned(),
                    )));
                }
            },
            result = &mut writer, if !writer_done => {
                result?;
                // FIN closes the logical stream. The peer does not owe a
                // reciprocal FIN. The buffered decoder preserves a partial
                // frame for the idle reader, which ignores retired SIDs.
                if !cfg!(feature = "test-anytls-legacy-frame-reader") {
                    return Ok(());
                }
                writer_done = true;
                close_deadline.as_mut().reset(
                    time::Instant::now() + ANYTLS_LOCAL_CLOSE_DRAIN_TIMEOUT,
                );
            }
            result = &mut reader => return result,
            _ = &mut close_deadline, if writer_done => return Ok(()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn wait_anytls_idle_command(
    client: &mut AsyncResidentTlsClient,
    frame_reader: &mut AnyTlsFrameReader,
    commands: &mut mpsc::Receiver<AnyTlsPhysicalCommand>,
    allocator: &mut AnyTlsSidAllocator,
    padding: &mut AnyTlsPhysicalPadding,
    idle_since: Instant,
    resources: AnyTlsOwnerResourceProfile,
    metrics: &AnyTlsOwnerMetrics,
) -> Option<(
    String,
    Option<AnyTlsInitialPayload>,
    AbsoluteDeadline,
    oneshot::Sender<Result<AnyTlsLogicalStreamLease, AnyTlsAcquireFailure>>,
)> {
    let idle_deadline = time::Instant::from_std(idle_since + resources.idle_session_timeout());
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(AnyTlsPhysicalCommand::Open {
                    target,
                    initial_payload,
                    deadline,
                    response,
                }) => {
                    if idle_since.elapsed() >= resources.idle_probe_threshold() {
                        metrics.cumulative_idle_probes.fetch_add(1, Ordering::Relaxed);
                        if probe_anytls_idle_session(
                            client,
                            frame_reader,
                            allocator,
                            padding,
                            resources,
                            metrics,
                        )
                        .await
                        .is_err()
                        {
                            metrics.cumulative_idle_probe_failures.fetch_add(1, Ordering::Relaxed);
                            let _ = response.send(Err(AnyTlsAcquireFailure::Retry(
                                "AnyTLS idle session heartbeat failed".to_owned(),
                            )));
                            return None;
                        }
                    }
                    return Some((target, initial_payload, deadline, response));
                }
                Some(AnyTlsPhysicalCommand::Close) | None => return None,
            },
            _ = time::sleep_until(idle_deadline) => {
                metrics.cumulative_idle_expirations.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            frame = frame_reader.read_frame(client) => match frame {
                Ok(frame) => match frame.cmd {
                    anytls_contract::CMD_HEART_REQUEST => {
                        if padding.write_frame(
                            client,
                            anytls_contract::CMD_HEART_RESPONSE,
                            frame.sid,
                            &[],
                            "write AnyTLS heartbeat response",
                            None,
                        ).await.is_err() {
                            return None;
                        }
                    }
                    anytls_contract::CMD_PSH | anytls_contract::CMD_FIN
                        if allocator.is_quarantined(frame.sid, resources) =>
                    {
                        metrics.late_frames.fetch_add(1, Ordering::Relaxed);
                    }
                    anytls_contract::CMD_SERVER_SETTINGS => {
                        observe_anytls_server_settings(&frame.data, metrics);
                    }
                    anytls_contract::CMD_UPDATE_PADDING if !frame.data.is_empty() => {
                        padding.observe_update(&frame.data).await;
                    }
                    anytls_contract::CMD_WASTE
                    | anytls_contract::CMD_UPDATE_PADDING
                    | anytls_contract::CMD_HEART_RESPONSE => {}
                    anytls_contract::CMD_ALERT => return None,
                    anytls_contract::CMD_PSH | anytls_contract::CMD_FIN => {
                        metrics.unknown_frames.fetch_add(1, Ordering::Relaxed);
                    }
                    anytls_contract::CMD_SYNACK => {}
                    _ => return None,
                },
                Err(_) => return None,
            }
        }
    }
}

async fn probe_anytls_idle_session(
    client: &mut AsyncResidentTlsClient,
    frame_reader: &mut AnyTlsFrameReader,
    allocator: &mut AnyTlsSidAllocator,
    padding: &mut AnyTlsPhysicalPadding,
    resources: AnyTlsOwnerResourceProfile,
    metrics: &AnyTlsOwnerMetrics,
) -> Result<(), String> {
    padding
        .write_frame(
            client,
            anytls_contract::CMD_HEART_REQUEST,
            0,
            &[],
            "write AnyTLS idle heartbeat",
            None,
        )
        .await?;
    time::timeout(resources.idle_probe_timeout(), async {
        loop {
            let frame = frame_reader.read_frame(client).await?;
            match frame.cmd {
                anytls_contract::CMD_HEART_RESPONSE => return Ok(()),
                anytls_contract::CMD_HEART_REQUEST => {
                    padding
                        .write_frame(
                            client,
                            anytls_contract::CMD_HEART_RESPONSE,
                            frame.sid,
                            &[],
                            "write AnyTLS heartbeat response",
                            None,
                        )
                        .await?;
                }
                anytls_contract::CMD_SERVER_SETTINGS => {
                    observe_anytls_server_settings(&frame.data, metrics);
                }
                anytls_contract::CMD_UPDATE_PADDING if !frame.data.is_empty() => {
                    padding.observe_update(&frame.data).await;
                }
                anytls_contract::CMD_PSH | anytls_contract::CMD_FIN
                    if allocator.is_quarantined(frame.sid, resources) =>
                {
                    metrics.late_frames.fetch_add(1, Ordering::Relaxed);
                }
                anytls_contract::CMD_WASTE | anytls_contract::CMD_UPDATE_PADDING => {}
                anytls_contract::CMD_ALERT => {
                    return Err("AnyTLS idle heartbeat received alert".to_owned());
                }
                anytls_contract::CMD_PSH | anytls_contract::CMD_FIN => {
                    metrics.unknown_frames.fetch_add(1, Ordering::Relaxed);
                }
                anytls_contract::CMD_SYNACK => {}
                command => {
                    return Err(format!(
                        "invalid AnyTLS command during idle heartbeat: {command}"
                    ));
                }
            }
        }
    })
    .await
    .map_err(|_| "AnyTLS idle heartbeat timeout".to_owned())?
}
