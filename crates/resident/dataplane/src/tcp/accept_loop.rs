use super::super::RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE;
use super::super::{PublicationEpoch, ResidentDataplaneGeneration, ResidentRuntimeCoordinator};
use super::*;

pub(crate) async fn resident_tcp_accept_loop_async(
    listener: TcpListener,
    coordinator: ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
    stop: SharedResidentStopSignal,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
    ready: std::sync::mpsc::SyncSender<&'static str>,
) {
    let active_generation = coordinator.active_generation_slot();
    let generation_gate = coordinator.generation_gate();
    if let Err(err) = listener.set_nonblocking(true) {
        append_event(
            &event_file,
            &event_lock,
            json!({"event": "tcp_listener_nonblocking_failed", "error": err.to_string()}),
        );
        return;
    }
    // SAFETY: The owned std TcpListener keeps the same open descriptor until
    // the registration is dropped. The accept loop only borrows it to accept.
    let listener = match unsafe { tokio::io::unix::AsyncFd::register(listener) } {
        Ok(listener) => listener,
        Err(err) => {
            append_event(
                &event_file,
                &event_lock,
                json!({"event": "tcp_async_listener_adopt_failed", "error": err.to_string()}),
            );
            return;
        }
    };
    let initial_generation = active_generation.load();
    let mut event = json!({
            "event": "tcp_worker_started",
            "proxy_count": initial_generation.services.tcp_router.proxy_count(),
            "dial_mode": initial_generation.services.tcp_router.dial_mode_name(),
            "flowStackBytes": initial_generation.plan.tcp_runtime_config.worker_stack_bytes,
            "flowStackScope": "resident shared data-plane runtime OS threads; not Tokio task stacks",
            "runtime": initial_generation.plan.tcp_runtime_config.json(),
            "generationAdmission": "active-generation-at-admission-commit",
    });
    append_tcp_execution_fields(&mut event, "async-accept-direct");
    event["proxyExecutionDescriptor"] = tcp_execution_descriptor("async-proxy-tls").to_value();
    drop(initial_generation);
    append_event(&event_file, &event_lock, event);
    let event_file: Arc<std::path::Path> = event_file.into();
    if ready.send("tcp").is_err() {
        return;
    }
    drop(ready);
    let mut stop_listener = stop.listener();
    let mut publication_listener = active_generation.subscribe_publication();
    let mut flows = tokio::task::JoinSet::new();
    let mut flow_shutdown = ResidentTaskSetShutdown::default();
    'accept: while !stop.load(Ordering::Relaxed) {
        let (reserved_publication, reserved_generation) = active_generation.load_versioned();
        if *publication_listener.borrow_and_update() != reserved_publication {
            continue;
        }
        if !reserved_generation.admission_is_open()
            || !generation_gate.is_active(reserved_generation.token())
        {
            if wait_while_tcp_admission_is_closed(
                &mut stop_listener,
                &mut publication_listener,
                &mut flows,
                &mut flow_shutdown,
            )
            .await
            {
                break;
            }
            continue;
        }
        let mut ready = loop {
            tokio::select! {
                _ = stop_listener.cancelled() => break 'accept,
                _ = publication_listener.changed() => continue 'accept,
                completed = flows.join_next(), if !flows.is_empty() => {
                    if let Some(completed) = completed {
                        record_resident_task_completion(&mut flow_shutdown, completed);
                    }
                }
                result = listener.readable() => match result {
                    Ok(ready) => break ready,
                    Err(err) => {
                        append_event(&event_file, &event_lock, json!({
                            "event": "tcp_listener_readiness_failed", "error": err.to_string(),
                        }));
                        break 'accept;
                    }
                }
            }
        };
        let permit = loop {
            tokio::select! {
                _ = stop_listener.cancelled() => break 'accept,
                _ = publication_listener.changed() => continue 'accept,
                completed = flows.join_next(), if !flows.is_empty() => {
                    if let Some(completed) = completed {
                        record_resident_task_completion(&mut flow_shutdown, completed);
                    }
                }
                permit = reserved_generation.physical.tcp_admission.acquire() => match permit {
                    Ok(permit) => break permit,
                    Err(err) => {
                        append_event(
                            &event_file,
                            &event_lock,
                            json!({
                                "event": "tcp_admission_failed",
                                "generation": reserved_generation.physical.id,
                                "error": err,
                            }),
                        );
                        break 'accept;
                    }
                }
            }
        };
        if stop.load(Ordering::Relaxed) {
            drop(permit);
            break;
        }
        if !reserved_generation.admission_is_open()
            || !generation_gate.is_active(reserved_generation.token())
        {
            drop(permit);
            continue;
        }
        let accepted = match ready.try_io(|listener| listener.get_ref().accept()) {
            Ok(accepted) => accepted.and_then(|(stream, peer)| {
                stream.set_nonblocking(true)?;
                Ok((TokioTcpStream::from_std(stream)?, peer))
            }),
            Err(_would_block) => {
                drop(permit);
                continue;
            }
        };
        match accepted {
            Ok((stream, peer)) => {
                let Some((router, metrics, lease)) =
                    commit_current_tcp_flow(&coordinator, "tcp", Some(permit), |g| {
                        g.services.tcp_router.clone()
                    })
                else {
                    append_event(
                        &event_file,
                        &event_lock,
                        json!({
                            "event": "tcp_flow_commit_failed", "peer": peer.to_string(),
                            "maximumAttempts": 1, "reason": "generation-admission-or-publication-changed",
                        }),
                    );
                    // No flow was committed. Dropping this accepted socket and
                    // reservation cannot affect any previously admitted flow.
                    continue;
                };
                spawn_async_tcp_flow(
                    &mut flows,
                    stream,
                    peer,
                    router,
                    metrics,
                    Arc::clone(&event_file),
                    Arc::clone(&event_lock),
                    lease,
                );
            }
            Err(err) => {
                drop(permit);
                append_event(
                    &event_file,
                    &event_lock,
                    json!({"event": "tcp_accept_failed", "error": err.to_string()}),
                );
                tokio::select! {
                    _ = stop_listener.cancelled() => break,
                    _ = time::sleep(Duration::from_millis(100)) => {}
                }
            }
        }
    }
    let drained =
        shutdown_resident_task_set(&mut flows, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE).await;
    flow_shutdown.joined = flow_shutdown.joined.saturating_add(drained.joined);
    flow_shutdown.cancelled = flow_shutdown.cancelled.saturating_add(drained.cancelled);
    flow_shutdown.panicked = flow_shutdown.panicked.saturating_add(drained.panicked);
    flow_shutdown.forced = flow_shutdown.forced.saturating_add(drained.forced);
    append_event(
        &event_file,
        &event_lock,
        json!({
            "event": "tcp_worker_stopped",
            "flowTasksJoined": flow_shutdown.joined,
            "flowTasksCancelled": flow_shutdown.cancelled,
            "flowTasksPanicked": flow_shutdown.panicked,
            "flowTasksForced": flow_shutdown.forced,
            "flowTasksPending": flows.len(),
        }),
    );
}

async fn wait_while_tcp_admission_is_closed(
    stop_listener: &mut crate::ResidentStopListener,
    publication_listener: &mut tokio::sync::watch::Receiver<PublicationEpoch>,
    flows: &mut tokio::task::JoinSet<()>,
    flow_shutdown: &mut ResidentTaskSetShutdown,
) -> bool {
    tokio::select! {
        _ = stop_listener.cancelled() => true,
        _ = publication_listener.changed() => false,
        completed = flows.join_next(), if !flows.is_empty() => {
            if let Some(completed) = completed {
                record_resident_task_completion(flow_shutdown, completed);
            }
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_async_tcp_flow(
    flows: &mut tokio::task::JoinSet<()>,
    stream: TokioTcpStream,
    peer: SocketAddr,
    router: Arc<ResidentTcpRouter>,
    metrics: Arc<ResidentDataplaneMetrics>,
    event_file: Arc<std::path::Path>,
    event_lock: Arc<Mutex<()>>,
    lease: super::flow_registry::ResidentTcpFlowLease,
) {
    let peer = resident_tcp_accepted_endpoint(peer);
    let flow_stop = lease.stop_handle();
    flows.spawn(async move {
        let _lease = lease;
        use ::lifecycle::events::{ResidentEventKind,ResidentEventMetadata,admit_event};
        let started=admit_event(ResidentEventMetadata::new(ResidentEventKind::TcpConnectionFinished).with_route_log_context()).map(|_|std::time::Instant::now());
        let Some(outcome) = run_until_resident_stop(
            &flow_stop,
            handle_tcp_connection_async_or_handoff(
                stream,
                peer,
                router,
                Arc::clone(&flow_stop),
                metrics,
                &event_file,
                &event_lock,
            ),
        )
        .await
        else {
            return;
        };
        match outcome {
            Ok(Some(mut event)) => {
                if let Some(start)=started && event.is_object(){event["elapsed_ms"]=json!(start.elapsed().as_millis());}
                append_event(&event_file, &event_lock, event)
            },
            Ok(None) => {}
            Err(err) => ::lifecycle::events::append_event_with_metadata(
                &event_file,&event_lock,
                ::lifecycle::events::ResidentEventMetadata::new(::lifecycle::events::ResidentEventKind::TcpConnectionFailed),
                ||json!({"event": "tcp_connection_failed", "peer": resident_socket_addr_display(peer), "error": err}),
            ),
        }
    });
}

type FlowLease = super::flow_registry::ResidentTcpFlowLease;
type TcpPermit = super::admission::ResidentTcpPermit;

fn reserve_tcp(
    current: &ResidentDataplaneGeneration,
    kind: &'static str,
    permit: &mut Option<TcpPermit>,
) -> Option<Result<FlowLease, String>> {
    current.drain_control.with_admission(|| {
        if permit
            .as_ref()
            .is_some_and(|p| !current.physical.tcp_admission.owns(p))
        {
            return Err("TCP permit belongs to a different physical runtime".to_owned());
        }
        let admission = permit
            .take()
            .map(|p| current.physical.tcp_admission.admitted(p));
        current
            .physical
            .tcp_flows
            .register(current.id.get(), kind, admission)
    })
}

pub(crate) fn commit_current_tcp_flow<T>(
    coordinator: &ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
    kind: &'static str,
    mut permit: Option<TcpPermit>,
    project: impl FnOnce(&ResidentDataplaneGeneration) -> T,
) -> Option<(T, Arc<ResidentDataplaneMetrics>, FlowLease)> {
    coordinator.reserve_current(ResidentDataplaneGeneration::token, |current| {
        let lease = reserve_tcp(current, kind, &mut permit)?.ok()?;
        Some((project(current), current.physical.metrics.clone(), lease))
    })
}

#[cfg(test)]
pub(crate) fn try_commit_tcp_flow(
    coordinator: &ResidentRuntimeCoordinator<ResidentDataplaneGeneration>,
    publication: PublicationEpoch,
    generation: &Arc<ResidentDataplaneGeneration>,
    kind: &'static str,
    permit: &mut Option<super::admission::ResidentTcpPermit>,
) -> Option<Result<super::flow_registry::ResidentTcpFlowLease, String>> {
    coordinator
        .with_current(publication, generation.token(), generation, |current| {
            reserve_tcp(current, kind, permit)
        })
        .flatten()
}

#[cfg(test)]
#[path = "../../tests/unit/tcp/accept_loop.rs"]
mod accept_loop_tests;

pub(super) fn resident_tcp_accepted_endpoint(addr: SocketAddr) -> SocketAddr {
    resident_normalized_socket_addr(addr)
}
