use super::*;
use std::pin::pin;
use std::task::{Context, Poll};

pub(in super::super::super) struct LocalSessions {
    context: ResidentUdpSessionShardContext,
    proxy_sessions: HashMap<UdpSessionKey, ResidentUdpProxyShardEntry>,
    direct_sessions: HashMap<UdpDirectSessionKey, ResidentUdpDirectShardEntry>,
    proxy_cleanup_tx: UdpSessionCleanupSender<UdpSessionKey>,
    direct_cleanup_tx: UdpSessionCleanupSender<UdpDirectSessionKey>,
    proxy_cleanup: [mpsc::Receiver<UdpSessionCleanup<UdpSessionKey>>; 2],
    direct_cleanup: [mpsc::Receiver<UdpSessionCleanup<UdpDirectSessionKey>>; 2],
    scan: tokio::sync::watch::Receiver<bool>,
    retired: UdpSessionReaper,
    next_actor_id: u64,
}

impl LocalSessions {
    pub(in super::super::super) fn new(
        generation: &ResidentDataplaneGeneration,
        registry: &GenerationRegistry,
        udp_reply: UdpReplyHandle,
    ) -> Self {
        let plan = &generation.plan.udp;
        let runtime_config = &plan.runtime_config;
        let event_file = &registry.event_file;
        let event_lock = &registry.event_lock;
        let metrics = &generation.metrics;
        let active_sessions = registry.active_sessions.clone();
        let session_admission = registry.admission.clone();
        let hysteria2_owner_registry = plan.hysteria2_owner_registry.clone();
        let tuic_owner_registry = plan.tuic_owner_registry.clone();
        let juicity_owner_registry = plan.juicity_owner_registry.clone();
        let anytls_owner_registry = plan.anytls_owner_registry.clone();
        let actor_stop = ResidentStopSignal::shared();
        let shared = Arc::new(UdpSessionSharedContext {
            event_file: event_file.clone(),
            event_lock: Arc::clone(event_lock),
            metrics: Arc::clone(metrics),
            udp_reply,
            active_sessions,
            hysteria2_owner_registry,
            tuic_owner_registry,
            juicity_owner_registry,
            anytls_owner_registry,
            session_idle_timeout: runtime_config.session_idle_timeout,
            proxy_session_idle_timeout: runtime_config.proxy_session_idle_timeout,
            response_buffer_idle_timeout: runtime_config.direct_response_buffer_idle_timeout,
            outbound_send_batch_limit: runtime_config.outbound_send_batch_limit,
            actor_stop: Arc::clone(&actor_stop),
        });
        let context = ResidentUdpSessionShardContext {
            shared,
            admission: session_admission,
            session_queue_depth: runtime_config.session_queue_depth,
            cleanup_queue_depth: runtime_config.per_shard_cleanup_queue_depth(),
        };

        let depth = context.cleanup_queue_depth;
        let (scan_tx, scan) = tokio::sync::watch::channel(false);
        let (tx, rx) = mpsc::channel(depth);
        let (overflow, overflow_rx) = mpsc::channel(depth);
        let proxy_cleanup_tx =
            UdpSessionCleanupSender::with_overflow(tx, overflow, scan_tx.clone());
        let proxy_cleanup = [rx, overflow_rx];
        let (tx, rx) = mpsc::channel(depth);
        let (overflow, overflow_rx) = mpsc::channel(depth);
        let direct_cleanup_tx = UdpSessionCleanupSender::with_overflow(tx, overflow, scan_tx);
        Self {
            context,
            proxy_sessions: HashMap::new(),
            direct_sessions: HashMap::new(),
            proxy_cleanup_tx,
            direct_cleanup_tx,
            proxy_cleanup,
            direct_cleanup: [rx, overflow_rx],
            scan,
            retired: UdpSessionReaper::new(depth),
            next_actor_id: 0,
        }
    }

    pub(in super::super::super) fn try_dispatch_proxy(
        &mut self,
        key: Arc<UdpSessionKey>,
        upstream: Arc<UdpSessionUpstream>,
        mut managed: ManagedUdpPacket,
        route: ResidentUdpRouteSelection,
        sniffed_domain: SharedUdpSniffedDomain,
    ) {
        self.context.metrics.udp_session_dispatch_queued();
        managed.work = Some(ResidentUdpWorkGuard::new(
            self.context.metrics.clone(),
            ResidentUdpWorkStage::Session,
        ));
        handle_proxy_shard_packet(
            ResidentUdpProxyShardPacket {
                key,
                upstream,
                managed,
                route,
                sniffed_domain,
            },
            &self.context,
            &self.proxy_cleanup_tx,
            &mut self.proxy_sessions,
            &mut self.retired,
            &mut self.next_actor_id,
        );
    }

    pub(in super::super::super) fn try_dispatch_direct(
        &mut self,
        key: UdpDirectSessionKey,
        mut managed: ManagedDirectUdpPacket,
        route: ResidentUdpRouteSelection,
        sniffed_domain: SharedUdpSniffedDomain,
    ) {
        self.context.metrics.udp_session_dispatch_queued();
        managed.work = Some(ResidentUdpWorkGuard::new(
            self.context.metrics.clone(),
            ResidentUdpWorkStage::Session,
        ));
        handle_direct_shard_packet(
            ResidentUdpDirectShardPacket {
                key,
                managed,
                route,
                sniffed_domain,
            },
            &self.context,
            &self.direct_cleanup_tx,
            &mut self.direct_sessions,
            &mut self.retired,
            &mut self.next_actor_id,
        );
    }

    pub(in super::super::super) fn retire_expired_route(
        &mut self,
        tuple: UdpGenerationPinKey,
        route: &ResidentUdpPinnedRoute,
    ) {
        match route {
            ResidentUdpPinnedRoute::Proxy {
                session_key,
                upstream,
                ..
            } => {
                if upstream.force_proxy_packet
                    && resident_udp_dns_fast_path_applies(tuple.original_dst)
                {
                    return;
                }
                retire_proxy_session(session_key, &mut self.proxy_sessions, &mut self.retired);
            }
            ResidentUdpPinnedRoute::Direct { route, .. } => {
                let key =
                    UdpDirectSessionKey::new(tuple.peer, tuple.original_dst, route.final_mark);
                retire_direct_session(&key, &mut self.direct_sessions, &mut self.retired);
            }
            _ => {}
        }
    }

    pub(in super::super::super) fn poll_io(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut progress = false;
        if !self.retired.is_empty()
            && let Poll::Ready(Some(failed)) = pin!(self.retired.join_next()).poll(cx)
        {
            if failed {
                self.context.metrics.udp_session_actor_panicked();
            }
            progress = true;
        }
        for rx in &mut self.proxy_cleanup {
            if self.retired.has_capacity()
                && let Poll::Ready(Some(cleanup)) = rx.poll_recv(cx)
            {
                retire_proxy_session_if_current(
                    cleanup,
                    &mut self.proxy_sessions,
                    &mut self.retired,
                );
                progress = true;
            }
        }
        for rx in &mut self.direct_cleanup {
            if self.retired.has_capacity()
                && let Poll::Ready(Some(cleanup)) = rx.poll_recv(cx)
            {
                retire_direct_session_if_current(
                    cleanup,
                    &mut self.direct_sessions,
                    &mut self.retired,
                );
                progress = true;
            }
        }
        if progress {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    pub(in super::super::super) fn reconcile(&mut self) {
        if *self.scan.borrow() {
            reconcile_finished_proxy_sessions(&mut self.proxy_sessions, &mut self.retired);
            reconcile_finished_direct_sessions(&mut self.direct_sessions, &mut self.retired);
        }
    }

    pub(in super::super::super) async fn shutdown(mut self, deadline: time::Instant) -> bool {
        self.context.actor_stop.store(true, Ordering::Release);
        for (_, entry) in self.proxy_sessions.drain() {
            self.retired.retire_for_shutdown(entry.session.handle);
        }
        for (_, entry) in self.direct_sessions.drain() {
            self.retired.retire_for_shutdown(entry.session.handle);
        }
        let (_, panicked, timed_out) = self.retired.join_until_deadline(deadline).await;
        if timed_out > 0 {
            self.context.metrics.udp_session_shutdown_deadline_hit();
        }
        for _ in 0..panicked {
            self.context.metrics.udp_session_actor_panicked();
        }
        panicked == 0 && timed_out == 0
    }
}

impl Drop for LocalSessions {
    fn drop(&mut self) {
        self.context.actor_stop.store(true, Ordering::Release);
        for entry in self.proxy_sessions.values() {
            entry.session.handle.abort();
        }
        for entry in self.direct_sessions.values() {
            entry.session.handle.abort();
        }
    }
}
