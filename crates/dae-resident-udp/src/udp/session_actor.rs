use smallvec::SmallVec;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use dae_outbound_core::NetworkType;

use super::*;

mod response;
use self::response::{drain_udp_session_responses, wait_and_record_udp_session_response};

pub struct ManagedUdpPacket {
    pub work: Option<ResidentUdpWorkGuard>,
    pub packet: UdpOriginalDstPacket,
    pub original_dst: SocketAddr,
    pub proxy: ResidentProxyBinding,
    pub data_udp_network_type: Option<NetworkType>,
    pub data_udp_availability: ResidentDataUdpAvailabilityHandle,
    pub force_proxy_packet: bool,
    pub dscp: u8,
}

pub(super) struct UdpQueuedPacketGuard<'a> {
    metrics: &'a ResidentDataplaneMetrics,
    session_dropped: Option<&'a AtomicUsize>,
    bytes: usize,
    completed: bool,
}

impl<'a> UdpQueuedPacketGuard<'a> {
    pub(super) fn new(metrics: &'a ResidentDataplaneMetrics, bytes: usize) -> Self {
        Self {
            metrics,
            session_dropped: None,
            bytes,
            completed: false,
        }
    }

    fn with_session_drops(mut self, dropped: &'a AtomicUsize) -> Self {
        self.session_dropped = Some(dropped);
        self
    }

    pub(super) fn complete(&mut self) {
        self.completed = true;
    }
}

impl Drop for UdpQueuedPacketGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.metrics.udp_session_queued_dropped(self.bytes);
            if let Some(dropped) = self.session_dropped {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub struct UdpSessionEntry {
    pub sender: mpsc::Sender<ManagedUdpPacket>,
    pub handle: JoinHandle<()>,
}

pub struct UdpSessionSharedContext {
    pub event_file: PathBuf,
    pub event_lock: Arc<Mutex<()>>,
    pub metrics: Arc<ResidentDataplaneMetrics>,
    pub udp_reply: UdpReplyHandle,
    pub active_sessions: Arc<AtomicUsize>,
    pub hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
    pub tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
    pub juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
    pub anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
    pub session_idle_timeout: Duration,
    pub proxy_session_idle_timeout: Duration,
    pub response_buffer_idle_timeout: Duration,
    pub outbound_send_batch_limit: usize,
    pub actor_stop: SharedResidentStopSignal,
}

impl UdpSessionSharedContext {
    pub(super) fn outbound_batch_limit(&self) -> usize {
        if cfg!(feature = "test-scalar-udp-send") {
            1
        } else {
            self.outbound_send_batch_limit.clamp(1, 32)
        }
    }

    pub(super) fn collect_outbound_batch<T>(
        &self,
        first: T,
        receiver: &mut mpsc::Receiver<T>,
    ) -> SmallVec<[T; 1]> {
        let mut batch = SmallVec::from_buf([first]);
        while batch.len() < self.outbound_batch_limit() {
            match receiver.try_recv() {
                Ok(packet) => batch.push(packet),
                Err(_) => break,
            }
        }
        batch
    }
}

pub type UdpSessionActorContext = Arc<UdpSessionSharedContext>;

struct UdpSessionUpstream {
    proxy: ResidentProxyBinding,
    availability: Option<(NetworkType, ResidentDataUdpAvailabilityHandle)>,
}

impl UdpSessionUpstream {
    fn record_validated_response(&self, validated: bool) {
        if validated && let Some((network_type, handle)) = &self.availability {
            handle.record(*network_type, unix_now_secs());
        }
    }
}

fn collect_packet_up_batch<T>(
    first: T,
    receiver: &mut mpsc::Receiver<T>,
    deferred: &mut Option<T>,
    limit: usize,
    post_limit: usize,
    payload_len: impl Fn(&T) -> usize,
) -> SmallVec<[T; 1]> {
    // An oversized frame uses the scalar stream path. Keep FIFO order even
    // when a frame fits in a POST on its own but not in the current batch.
    let mut room = post_limit.saturating_sub(payload_len(&first) + 2);
    let mut batch = SmallVec::from_buf([first]);
    while batch.len() < limit && room >= 2 {
        let Ok(packet) = receiver.try_recv() else {
            break;
        };
        let frame_len = payload_len(&packet) + 2;
        if frame_len > room {
            *deferred = Some(packet);
            break;
        }
        room -= frame_len;
        batch.push(packet);
    }
    batch
}

async fn flush_udp_batch<T>(
    stop: &mut ResidentStopListener,
    timeout: Duration,
    flush: impl std::future::Future<Output = T>,
) -> Option<Result<T, time::error::Elapsed>> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => None,
        result = time::timeout(timeout, flush) => Some(result),
    }
}

pub fn spawn_udp_session_actor(
    key: UdpSessionKey,
    actor_id: u64,
    context: UdpSessionActorContext,
    receiver: mpsc::Receiver<ManagedUdpPacket>,
    cleanup_tx: impl Into<UdpSessionCleanupSender<UdpSessionKey>>,
) -> JoinHandle<()> {
    let cleanup = UdpSessionCleanupGuard::new(
        key.clone(),
        actor_id,
        cleanup_tx.into(),
        Arc::clone(&context.metrics),
    );
    tokio::spawn(async move {
        let _cleanup = cleanup;
        run_udp_session_actor(key, context, receiver).await;
    })
}

async fn run_udp_session_actor(
    key: UdpSessionKey,
    context: UdpSessionActorContext,
    mut receiver: mpsc::Receiver<ManagedUdpPacket>,
) {
    let _guard = UdpManagedSessionGuard::new(
        Arc::clone(&context.active_sessions),
        Arc::clone(&context.metrics),
    );
    append_event_with_metadata(
        &context.event_file,
        &context.event_lock,
        ResidentEventMetadata::new(ResidentEventKind::UdpSessionStarted),
        || {
            json!({
                "event": ResidentEventKind::UdpSessionStarted.name(),
                "packetSession": key.to_value(),
            })
        },
    );

    let mut packets = 0_u64;
    let dequeued_dropped = AtomicUsize::new(0);
    let mut stop_reason = "queue-closed".to_owned();
    let mut executor: Option<UdpSessionExecutor> = None;
    let mut upstream = None;
    let idle_timeout = key.idle_timeout(context.proxy_session_idle_timeout);
    let mut last_activity = time::Instant::now();
    let idle_timer = time::sleep(idle_timeout);
    tokio::pin!(idle_timer);
    let response_buffer_timer = time::sleep(idle_timeout);
    tokio::pin!(response_buffer_timer);
    let mut armed_response_buffer_deadline = None;
    let mut stop_listener = context.actor_stop.listener();
    let mut idle_retiring = false;
    let mut next_packet: Option<ManagedUdpPacket> = None;
    'session: loop {
        // Seal on expiry, then let recv observe EOF after pending sends finish.
        if !idle_retiring
            && time::Instant::now() >= last_activity + idle_timeout
            && receiver.is_empty()
            && next_packet.is_none()
        {
            receiver.close();
            idle_retiring = true;
        }
        if !idle_retiring {
            idle_timer.as_mut().reset(last_activity + idle_timeout);
        }
        let response_buffer_deadline = executor.as_ref().and_then(|executor| {
            executor.response_buffer_reclaim_deadline(context.response_buffer_idle_timeout)
        });
        if response_buffer_deadline != armed_response_buffer_deadline {
            if let Some(deadline) = response_buffer_deadline {
                response_buffer_timer.as_mut().reset(deadline);
            }
            armed_response_buffer_deadline = response_buffer_deadline;
        }
        // Keep reads live while a paced POST cannot start. Gathering the
        // batch after the wait includes packets arriving in this interval.
        // Longer custom delays stay under the existing send timeout.
        let next_post = executor
            .as_ref()
            .and_then(UdpSessionExecutor::earliest_post_start)
            .filter(|deadline| {
                let remaining = deadline.saturating_duration_since(time::Instant::now());
                !remaining.is_zero() && remaining <= Duration::from_millis(50)
            });
        tokio::select! {
            biased;
            _ = stop_listener.cancelled() => {
                stop_reason = "generation-stop".to_owned();
                break;
            }
            maybe_managed = async {
                if let Some(deadline) = next_post {
                    time::sleep_until(deadline).await;
                }
                match next_packet.take() {
                    Some(packet) => Some(packet),
                    None => receiver.recv().await,
                }
            } => {
                let managed = match maybe_managed {
                    Some(managed) => managed,
                    None => {
                        if idle_retiring { stop_reason = "idle-timeout".to_owned(); }
                        break;
                    }
                };
                if executor.is_none() {
                    let mut selected_executor = if managed.force_proxy_packet {
                        UdpSessionExecutor::new_proxy_packet_with_transport_owner(
                            managed.proxy.clone(),
                            context.hysteria2_owner_registry.clone(),
                            context.tuic_owner_registry.clone(),
                            context.juicity_owner_registry.clone(),
                            context.anytls_owner_registry.clone(),
                        )
                    } else {
                        UdpSessionExecutor::new_with_transport_owner(
                            managed.proxy.clone(),
                            managed.original_dst,
                            context.hysteria2_owner_registry.clone(),
                            context.tuic_owner_registry.clone(),
                            context.juicity_owner_registry.clone(),
                            context.anytls_owner_registry.clone(),
                        )
                    };
                    selected_executor.set_runtime_metrics(Arc::clone(&context.metrics));
                    selected_executor.use_actor_packet_up();
                    executor = Some(selected_executor);
                    upstream = Some(UdpSessionUpstream {
                        proxy: managed.proxy.clone(),
                        availability: managed
                            .data_udp_network_type
                            .map(|network_type| (network_type, managed.data_udp_availability.clone())),
                    });
                }
                let batch_limit = context.outbound_batch_limit();
                let post_limit = executor.as_ref().and_then(|executor| executor.packet_up_post_limit());
                let (batch, can_batch) = if let Some(post_limit) = post_limit {
                    let batch = collect_packet_up_batch(managed, &mut receiver, &mut next_packet, batch_limit, post_limit, |packet| packet.packet.payload.len());
                    let can_batch = batch.len() > 1 && executor.as_mut().is_some_and(|executor| executor.begin_datagram_batch(batch_limit));
                    (batch, can_batch)
                } else {
                    let can_batch = !receiver.is_empty() && executor.as_mut().is_some_and(|executor| executor.begin_datagram_batch(batch_limit));
                    let batch = if can_batch { context.collect_outbound_batch(managed, &mut receiver) } else { SmallVec::from_buf([managed]) };
                    (batch, can_batch)
                };
                // Dequeued batch members remain accepted queued work until
                // their exchange result is recorded. Cancellation must also
                // account for members no longer present in the receiver.
                let batch = batch.into_iter().map(|managed| {
                    let guard = UdpQueuedPacketGuard::new(&context.metrics, managed.packet.payload.len()).with_session_drops(&dequeued_dropped);
                    (managed, guard)
                }).collect::<SmallVec<[_; 1]>>();
                let mut completed = SmallVec::<[_; 1]>::with_capacity(batch.len());
                for (mut managed, queued) in batch {
                    let mut work = managed.work.take();
                    if let Some(work) = work.as_mut() { work.transition(ResidentUdpWorkStage::Processing); }
                    last_activity = time::Instant::now();
                    packets += 1;
                    let (exchange, execute_timed_out) = match executor.as_mut() {
                    Some(executor) => tokio::select! {
                        biased;
                        _ = stop_listener.cancelled() => {
                            stop_reason = "generation-stop".to_owned();
                            break 'session;
                        }
                        result = time::timeout(
                            RESIDENT_UDP_RESPONSE_TIMEOUT,
                            executor.execute_proxy_packet(
                                &managed.proxy,
                                managed.original_dst,
                                &managed.packet.payload,
                            ),
                        ) => match result {
                            Ok(exchange) => (exchange, false),
                            Err(_) => (
                                Err(format!(
                                    "UDP session executor timed out after {}ms (stage={}){}",
                                    RESIDENT_UDP_RESPONSE_TIMEOUT.as_millis(),
                                    executor.execution_stage(),
                                    executor.packet_up_submission(),
                                )),
                                true,
                            ),
                        }
                    },
                    None => (
                        Err("UDP session executor was not initialized".to_owned()),
                        false,
                    ),
                };
                    completed.push((managed, work, exchange, execute_timed_out, queued));
                    if execute_timed_out { break; }
                }
                let sent = if can_batch {
                    let mark = upstream.as_ref().map_or(0, |upstream| upstream.proxy.effective_socket_mark());
                    let Some(executor) = executor.as_mut() else { stop_reason = "executor-missing".to_owned(); break 'session; };
                    let Some(sent) = flush_udp_batch(
                        &mut stop_listener,
                        RESIDENT_UDP_RESPONSE_TIMEOUT,
                        executor.flush_datagram_batch(mark),
                    ).await else { stop_reason = "generation-stop".to_owned(); break 'session; };
                    sent
                } else { Ok(SmallVec::new()) };
                let mut sent = match sent {
                    Ok(sent) => sent.into_iter(),
                    Err(_) => {
                        let progress = executor.as_ref().map_or_else(String::new, |executor| executor.packet_up_submission());
                        for (_, _, exchange, timed_out, _) in &mut completed {
                            if exchange.is_ok() { *exchange = Err(format!("UDP outbound batch send timed out{progress}")); }
                            *timed_out = true;
                        }
                        SmallVec::new().into_iter()
                    }
                };
                // The first scalar exchange may have opened a PacketUp session.
                let h3_packet_up = post_limit.is_some() || executor.as_ref().is_some_and(|executor| executor.packet_up_post_limit().is_some());
                let mut end_after_upload = None;
                for (managed, _work, mut exchange, execute_timed_out, mut queued) in completed {
                    if can_batch && exchange.is_ok() && let Some(Err(error)) = sent.next() {
                        if h3_packet_up {
                            end_after_upload.get_or_insert("packet-up-upload-failed");
                        }
                        exchange = Err(error);
                    }
                if h3_packet_up && exchange.is_err() && !can_batch {
                    end_after_upload.get_or_insert("packet-up-upload-failed");
                }
                tokio::select! {
                    biased;
                    _ = stop_listener.cancelled() => {
                        stop_reason = "generation-stop".to_owned();
                        break 'session;
                    }
                    validated = record_udp_exchange_result(
                        &managed.proxy,
                        managed.packet,
                        managed.original_dst,
                        managed.dscp,
                        &context.event_file,
                        &context.event_lock,
                        &context.metrics,
                        &context.udp_reply,
                        &key,
                        exchange,
                        &mut last_activity,
                    ) => {
                        if let Some(upstream) = upstream.as_ref() {
                            upstream.record_validated_response(validated);
                        }
                    }
                }
                queued.complete();
                if execute_timed_out {
                    if h3_packet_up {
                        end_after_upload = Some("execute-timeout");
                        continue;
                    }
                    stop_reason = "execute-timeout".to_owned();
                    break 'session;
                }
                }
                if let (Some(executor), Some(upstream)) = (executor.as_mut(), upstream.as_ref())
                {
                    let drain = async {
                        // Keep the normal drain quantum, and allow one final
                        // bounded drain of older replies on upload failure.
                        let rounds = if end_after_upload.is_some() { batch_limit } else { 1 };
                        for _ in 0..rounds {
                            let drained = drain_udp_session_responses(
                                &key,
                                &context,
                                executor,
                                upstream,
                                &mut last_activity,
                            ).await?;
                            if !drained {
                                break;
                            }
                        }
                        Ok(())
                    };
                    tokio::select! {
                        biased;
                        _ = stop_listener.cancelled() => {
                            stop_reason = "generation-stop".to_owned();
                            break 'session;
                        }
                        result = drain => if let Err(err) = result {
                            stop_reason = err;
                            break 'session;
                        }
                    }
                }
                if let Some(reason) = end_after_upload {
                    stop_reason = reason.to_owned();
                    break 'session;
                }
            }
            response = wait_and_record_udp_session_response(
                &key,
                &context,
                &mut executor,
                upstream.as_ref(),
                &mut last_activity,
            ), if executor.is_some() && upstream.is_some() => {
                if let Err(err) = response {
                    stop_reason = err;
                    break;
                }
            }
            _ = &mut response_buffer_timer, if response_buffer_deadline.is_some() => {
                if let Some(executor) = executor.as_mut() {
                    executor.reclaim_response_buffer_if_idle(
                        time::Instant::now(), context.response_buffer_idle_timeout,
                    );
                }
            }
            _ = &mut idle_timer, if !idle_retiring => {}
        }
    }

    let deferred_dropped = next_packet.take().map_or(0, |packet| {
        context
            .metrics
            .udp_session_queued_dropped(packet.packet.payload.len());
        1
    });
    let queued_dropped = dequeued_dropped.load(Ordering::Relaxed)
        + deferred_dropped
        + finish_udp_actor_queue(
            &mut receiver,
            &context.metrics,
            |packet| packet.packet.payload.len(),
            async {
                if let Some(mut executor) = executor {
                    executor.shutdown().await;
                }
            },
        )
        .await;
    append_event_with_metadata(
        &context.event_file,
        &context.event_lock,
        ResidentEventMetadata::new(ResidentEventKind::UdpSessionStopped),
        || {
            json!({
                "event": ResidentEventKind::UdpSessionStopped.name(),
                "reason": stop_reason,
                "packet_count": packets,
                "queued_dropped": queued_dropped,
                "packetSession": key.to_value(),
            })
        },
    );
}

#[cfg(test)]
#[path = "session_actor/packet_up_tests.rs"]
mod packet_up_tests;

pub(super) async fn finish_udp_actor_queue<T>(
    receiver: &mut mpsc::Receiver<T>,
    metrics: &ResidentDataplaneMetrics,
    payload_len: impl Fn(&T) -> usize,
    shutdown: impl std::future::Future<Output = ()>,
) -> usize {
    receiver.close();
    let mut dropped = 0;
    let deadline = time::Instant::now() + RESIDENT_RUNTIME_FORCED_TASK_JOIN_GRACE;
    // A sender that obtained channel capacity before close can still publish.
    // Use the receiver's EOF rather than a snapshot of its currently visible items.
    let _ = time::timeout_at(deadline, async {
        while let Some(packet) = receiver.recv().await {
            metrics.udp_session_queued_dropped(payload_len(&packet));
            dropped += 1;
        }
        shutdown.await;
    })
    .await;
    dropped
}

pub(super) struct UdpManagedSessionGuard {
    active_sessions: Arc<AtomicUsize>,
    metrics: Arc<ResidentDataplaneMetrics>,
}

impl UdpManagedSessionGuard {
    pub(super) fn new(
        active_sessions: Arc<AtomicUsize>,
        metrics: Arc<ResidentDataplaneMetrics>,
    ) -> Self {
        active_sessions.fetch_add(1, Ordering::Relaxed);
        metrics.udp_opened();
        Self {
            active_sessions,
            metrics,
        }
    }
}

impl Drop for UdpManagedSessionGuard {
    fn drop(&mut self) {
        self.metrics.udp_closed();
        self.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn executor_state_does_not_inline_the_largest_transport() {
        assert!(
            std::mem::size_of::<Option<UdpSessionExecutor>>() <= 4 * std::mem::size_of::<usize>()
        );
    }
}

#[cfg(test)]
#[path = "session_actor/close_tests.rs"]
mod close_tests;
