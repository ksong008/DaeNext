use super::*;

pub(super) async fn run_resident_dns_tcp_bind_listener_async(
    listener: TokioTcpListener,
    configured: String,
    local_addr: SocketAddr,
    coordinator: ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
    stop: SharedResidentStopSignal,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
    resources: ResidentDnsResourceProfile,
) {
    append_event(
        &event_file,
        &event_lock,
        json!({
            "event": "dns_bind_listener_started",
            "configured": configured,
            "local_addr": local_addr.to_string(),
            "network": "tcp",
            "handler": "resident-dns-tcp",
            "max_inflight": resources.bind_tcp_connections(),
            "max_query_inflight": resources.bind_tcp_queries(),
            "max_query_inflight_per_connection": resources.bind_tcp_queries_per_connection(),
            "resources": resources.json(),
        }),
    );
    let semaphore = Arc::new(Semaphore::new(resources.bind_tcp_connections()));
    let query_semaphore = Arc::new(Semaphore::new(resources.bind_tcp_queries()));
    let mut tasks = tokio::task::JoinSet::new();
    let mut admission_wait_active = false;
    while !stop.load(Ordering::Relaxed) {
        let admission = accept_resident_dns_tcp_bind_connection_async(
            &listener,
            &semaphore,
            &mut tasks,
            &stop,
            || {
                if admission_wait_active {
                    return;
                }
                admission_wait_active = true;
                append_event(
                    &event_file,
                    &event_lock,
                    json!({
                        "event": "dns_bind_admission_wait",
                        "local_addr": local_addr.to_string(),
                        "network": "tcp",
                        "mode": "kernel-listen-backlog",
                        "max_inflight": resources.bind_tcp_connections(),
                    }),
                );
            },
        )
        .await;
        let ResidentDnsTcpBindAdmission::Accepted {
            stream,
            peer,
            permit,
            waited,
        } = (match admission {
            Ok(admission) => admission,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => {
                if !stop.load(Ordering::Relaxed) {
                    append_event(
                        &event_file,
                        &event_lock,
                        json!({
                            "event": "dns_bind_accept_failed",
                            "local_addr": local_addr.to_string(),
                            "network": "tcp",
                            "error": err.to_string(),
                        }),
                    );
                }
                continue;
            }
        })
        else {
            break;
        };
        if !waited {
            admission_wait_active = false;
        }
        let mut committed = None;
        for _ in 0..2 {
            let (publication, generation) = coordinator.load_versioned();
            if let Some(result) = crate::tcp::try_commit_tcp_flow(
                &coordinator,
                publication,
                &generation,
                "dns-tcp-bind",
                &mut None,
            ) {
                committed = result.ok().map(|lease| (generation, lease));
                break;
            }
        }
        let Some((generation, lease)) = committed else {
            continue;
        };
        let dns_resources = generation.dns_resources.clone();
        let dns = Arc::clone(&generation.dns);
        let metrics = Arc::clone(&generation.metrics);
        let flow_stop = lease.stop_handle();
        drop(generation);
        let task_event_file = event_file.clone();
        let task_event_lock = Arc::clone(&event_lock);
        let query_semaphore = Arc::clone(&query_semaphore);
        tasks.spawn(async move {
            let _lease = lease;
            let _dns_resources = dns_resources;
            handle_resident_dns_tcp_bind_connection_async(
                stream,
                peer,
                local_addr,
                dns,
                metrics,
                flow_stop,
                query_semaphore,
                task_event_file,
                task_event_lock,
                resources,
                permit,
            )
            .await;
        });
    }
    let shutdown =
        shutdown_resident_task_set(&mut tasks, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE).await;
    append_event(
        &event_file,
        &event_lock,
        json!({
            "event": "dns_bind_listener_stopped",
            "local_addr": local_addr.to_string(),
            "network": "tcp",
            "tasksJoined": shutdown.joined,
            "tasksCancelled": shutdown.cancelled,
            "tasksPanicked": shutdown.panicked,
            "tasksForced": shutdown.forced,
        }),
    );
}

pub(super) async fn handle_resident_dns_tcp_bind_connection_async(
    stream: TokioTcpStream,
    peer: SocketAddr,
    local_addr: SocketAddr,
    dns: Arc<ResidentDnsPlan>,
    metrics: Arc<ResidentDataplaneMetrics>,
    stop: SharedResidentStopSignal,
    query_semaphore: Arc<Semaphore>,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
    resources: ResidentDnsResourceProfile,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let _tcp_guard = ResidentTcpConnectionGuard::new(Arc::clone(&metrics));
    let (mut reader, writer) = stream.into_split();
    let (response_tx, response_rx) =
        tokio::sync::mpsc::channel(resources.bind_tcp_queries_per_connection());
    let writer_task = run_resident_dns_tcp_bind_writer_async(
        writer,
        response_rx,
        peer,
        local_addr,
        Arc::clone(&metrics),
        event_file.clone(),
        Arc::clone(&event_lock),
    );
    tokio::pin!(writer_task);
    let mut tasks = tokio::task::JoinSet::new();
    let mut accepting = true;
    let mut abort_pending = false;
    let mut writer_finished = false;
    let mut stop_listener = stop.listener();
    let outstanding_ids = Arc::new(Mutex::new(BTreeSet::new()));
    let mut frame_reader = DnsTcpFrameReader::default();

    loop {
        if !accepting && tasks.is_empty() {
            break;
        }
        tokio::select! {
            _ = stop_listener.cancelled() => {
                abort_pending = true;
                break;
            }
            writer_result = &mut writer_task => {
                writer_finished = true;
                abort_pending = true;
                if let Err(error) = writer_result {
                    append_event(
                        &event_file,
                        &event_lock,
                        json!({
                            "event": "dns_bind_response_send_failed",
                            "local_addr": local_addr.to_string(),
                            "peer": peer.to_string(),
                            "network": "tcp",
                            "error": error,
                        }),
                    );
                }
                break;
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            received = read_dns_tcp_payload_bind_timeout_async(&mut frame_reader, &mut reader),
                if accepting && tasks.len() < resources.bind_tcp_queries_per_connection() =>
            {
                let request = match received {
                    Ok(Some(request)) => request,
                    Ok(None) => {
                        accepting = false;
                        continue;
                    }
                    Err(error) => {
                        append_event(
                            &event_file,
                            &event_lock,
                            json!({
                                "event": "dns_bind_receive_failed",
                                "local_addr": local_addr.to_string(),
                                "peer": peer.to_string(),
                                "network": "tcp",
                                "error": error,
                            }),
                        );
                        abort_pending = true;
                        break;
                    }
                };
                metrics.add_upload(request.len());
                let request_id_guard = match ResidentDnsTcpRequestIdGuard::claim(
                    &request,
                    Arc::clone(&outstanding_ids),
                ) {
                    Ok(guard) => guard,
                    Err(error) => {
                        let response_tx = response_tx.clone();
                        tasks.spawn(async move {
                            let _ = response_tx
                                .send(ResidentDnsTcpBindResponse {
                                    request,
                                    result: Err(error),
                                    _request_id_guard: None,
                                })
                                .await;
                        });
                        continue;
                    }
                };
                let permit = {
                    let mut admission_stop = stop.listener();
                    tokio::select! {
                        permit = Arc::clone(&query_semaphore).acquire_owned() => match permit {
                            Ok(permit) => permit,
                            Err(_) => {
                                abort_pending = true;
                                break;
                            }
                        },
                        _ = admission_stop.cancelled() => {
                            abort_pending = true;
                            break;
                        }
                    }
                };
                let dns = Arc::clone(&dns);
                let response_tx = response_tx.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let result =
                        handle_resident_dns_local_trace_async(&dns, local_addr, &request).await;
                    let _ = response_tx
                        .send(ResidentDnsTcpBindResponse {
                            request,
                            result,
                            _request_id_guard: request_id_guard,
                        })
                        .await;
                });
            }
        }
    }

    if abort_pending {
        tasks.abort_all();
    }
    while tasks.join_next().await.is_some() {}
    drop(response_tx);
    if !writer_finished {
        let _ = time::timeout(DNS_BIND_TCP_IO_TIMEOUT, &mut writer_task).await;
    }
}

struct ResidentDnsTcpBindResponse {
    request: Vec<u8>,
    result: Result<ResidentDnsQueryResult, String>,
    _request_id_guard: Option<ResidentDnsTcpRequestIdGuard>,
}

struct ResidentDnsTcpRequestIdGuard {
    id: u16,
    outstanding_ids: Arc<Mutex<BTreeSet<u16>>>,
}

impl ResidentDnsTcpRequestIdGuard {
    fn claim(
        request: &[u8],
        outstanding_ids: Arc<Mutex<BTreeSet<u16>>>,
    ) -> Result<Option<Self>, String> {
        let Some(id) = request
            .get(0..2)
            .map(|id| u16::from_be_bytes([id[0], id[1]]))
        else {
            return Ok(None);
        };
        let mut active = outstanding_ids
            .lock()
            .map_err(|_| "resident DNS TCP outstanding request ID lock poisoned".to_owned())?;
        if !active.insert(id) {
            return Err(format!(
                "resident DNS TCP client reused outstanding request ID {id}"
            ));
        }
        drop(active);
        Ok(Some(Self {
            id,
            outstanding_ids,
        }))
    }
}

impl Drop for ResidentDnsTcpRequestIdGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = self.outstanding_ids.lock() {
            active.remove(&self.id);
        }
    }
}

async fn run_resident_dns_tcp_bind_writer_async(
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    mut responses: tokio::sync::mpsc::Receiver<ResidentDnsTcpBindResponse>,
    peer: SocketAddr,
    local_addr: SocketAddr,
    metrics: Arc<ResidentDataplaneMetrics>,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
) -> Result<(), String> {
    while let Some(response) = responses.recv().await {
        match response.result {
            Ok(result) => {
                let response_len = result.response.len();
                if let Err(error) =
                    write_dns_tcp_payload_bind_timeout_async(&mut writer, &result.response).await
                {
                    append_event_with_metadata(
                        &event_file,
                        &event_lock,
                        ResidentEventMetadata::new(ResidentEventKind::DnsPathChosen),
                        || {
                            dns_path_chosen_event(DnsPathChosenEventInput {
                                local_addr,
                                peer,
                                network: "tcp",
                                handler: "resident-dns-tcp",
                                request_bytes: response.request.len(),
                                response_bytes: response_len,
                                sent_bytes: None,
                                send_error: Some(&error),
                                trace: &result.trace,
                            })
                        },
                    );
                    return Err(error);
                }
                metrics.add_download(response_len);
                append_event_with_metadata(
                    &event_file,
                    &event_lock,
                    ResidentEventMetadata::new(ResidentEventKind::DnsPathChosen),
                    || {
                        dns_path_chosen_event(DnsPathChosenEventInput {
                            local_addr,
                            peer,
                            network: "tcp",
                            handler: "resident-dns-tcp",
                            request_bytes: response.request.len(),
                            response_bytes: response_len,
                            sent_bytes: Some(response_len + 2),
                            send_error: None,
                            trace: &result.trace,
                        })
                    },
                );
                append_event_with_metadata(
                    &event_file,
                    &event_lock,
                    ResidentEventMetadata::new(ResidentEventKind::DnsBindQueryFinished),
                    || {
                        json!({
                            "event": "dns_bind_query_finished",
                            "local_addr": local_addr.to_string(),
                            "peer": peer.to_string(),
                            "network": "tcp",
                            "request_bytes": response.request.len(),
                            "response_bytes": response_len,
                            "sent_bytes": response_len + 2,
                            "handler": "resident-dns-tcp",
                        })
                    },
                );
            }
            Err(error) => {
                write_resident_dns_tcp_bind_failure_response(
                    &mut writer,
                    &response.request,
                    metrics.as_ref(),
                )
                .await?;
                append_event(
                    &event_file,
                    &event_lock,
                    json!({
                        "event": "dns_bind_query_failed",
                        "local_addr": local_addr.to_string(),
                        "peer": peer.to_string(),
                        "network": "tcp",
                        "request_bytes": response.request.len(),
                        "error": error,
                    }),
                );
            }
        }
    }
    Ok(())
}

async fn write_resident_dns_tcp_bind_failure_response(
    stream: &mut (impl AsyncWrite + Unpin),
    request: &[u8],
    metrics: &ResidentDataplaneMetrics,
) -> Result<(), String> {
    let Some(response) = dns_bind_failure_response(request) else {
        return Ok(());
    };
    write_dns_tcp_payload_bind_timeout_async(stream, &response).await?;
    metrics.add_download(response.len());
    Ok(())
}

async fn read_dns_tcp_payload_bind_timeout_async(
    frame_reader: &mut DnsTcpFrameReader,
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<Option<Vec<u8>>, String> {
    read_dns_tcp_payload_with_timeout_async(frame_reader, stream, DNS_BIND_TCP_IO_TIMEOUT).await
}

async fn read_dns_tcp_payload_with_timeout_async<S>(
    frame_reader: &mut DnsTcpFrameReader,
    stream: &mut S,
    timeout: std::time::Duration,
) -> Result<Option<Vec<u8>>, String>
where
    S: AsyncRead + Unpin,
{
    time::timeout(timeout, frame_reader.read_frame(stream))
        .await
        .map_err(|_| "DNS TCP bind read timeout".to_owned())?
}

async fn write_dns_tcp_payload_bind_timeout_async(
    stream: &mut (impl AsyncWrite + Unpin),
    payload: &[u8],
) -> Result<(), String> {
    write_dns_tcp_payload_with_timeout_async(stream, payload, DNS_BIND_TCP_IO_TIMEOUT).await
}

async fn write_dns_tcp_payload_with_timeout_async<S>(
    stream: &mut S,
    payload: &[u8],
    timeout: std::time::Duration,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
    time::timeout(timeout, write_dns_tcp_payload_async(stream, payload))
        .await
        .map_err(|_| "DNS TCP bind write timeout".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::tests::{QUERY, dns_query_for_test};
    use std::time::Duration;

    #[test]
    fn dns_bind_tcp_rejects_a_duplicate_outstanding_request_id_until_release() {
        let outstanding_ids = Arc::new(Mutex::new(BTreeSet::new()));
        let query = dns_query_for_test(0x5151, "duplicate.example");
        let first = ResidentDnsTcpRequestIdGuard::claim(&query, Arc::clone(&outstanding_ids))
            .unwrap()
            .unwrap();
        let error = ResidentDnsTcpRequestIdGuard::claim(&query, Arc::clone(&outstanding_ids))
            .err()
            .expect("duplicate outstanding DNS TCP request ID was admitted");
        assert!(error.contains(&format!("reused outstanding request ID {}", 0x5151_u16)));

        drop(first);
        assert!(
            ResidentDnsTcpRequestIdGuard::claim(&query, outstanding_ids)
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn dns_bind_tcp_read_timeout_closes_slow_client() {
        let (_client, mut server) = tokio::io::duplex(64);

        let mut frame_reader = DnsTcpFrameReader::default();
        let err = read_dns_tcp_payload_with_timeout_async(
            &mut frame_reader,
            &mut server,
            Duration::from_millis(1),
        )
        .await
        .unwrap_err();

        assert!(err.contains("read timeout"));
    }

    #[tokio::test]
    async fn dns_bind_tcp_write_timeout_closes_slow_client() {
        let (mut client, _server) = tokio::io::duplex(1);

        let err =
            write_dns_tcp_payload_with_timeout_async(&mut client, QUERY, Duration::from_millis(1))
                .await
                .unwrap_err();

        assert!(err.contains("write timeout"));
    }
}
