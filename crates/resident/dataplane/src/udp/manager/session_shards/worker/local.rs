use super::*;
use futures_util::StreamExt;
use std::task::{Context, Poll};

pub(in super::super::super) struct LocalSessions {
    context: ResidentUdpSessionShardContext,
    proxy_sessions: HashMap<Arc<UdpSessionKey>, ResidentUdpProxyShardEntry>,
    direct_sessions: HashMap<UdpDirectSessionKey, ResidentUdpDirectShardEntry>,
    drivers: Drivers,
    next_actor_id: u64,
}

impl LocalSessions {
    pub(in super::super::super) fn new(
        generation: &ResidentDataplaneGeneration,
        registry: &GenerationRegistry,
        udp_reply: UdpReplyHandle,
    ) -> Self {
        let plan = &generation.services.udp;
        let runtime_config = &plan.runtime_config;
        let event_file = &registry.event_file;
        let event_lock = &registry.event_lock;
        let metrics = &generation.physical.metrics;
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
            udp_cold_start: runtime_config.udp_cold_start,
        };
        Self {
            context,
            proxy_sessions: HashMap::new(),
            direct_sessions: HashMap::new(),
            drivers: Drivers::default(),
            next_actor_id: 0,
        }
    }

    pub(in super::super::super) fn try_dispatch_proxy(
        &mut self,
        key: &Arc<UdpSessionKey>,
        upstream: &Arc<UdpSessionUpstream>,
        mut managed: ManagedUdpPacket,
        route: ResidentUdpRouteSelection,
        sniffed_domain: &str,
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
            &mut self.drivers,
            &mut self.proxy_sessions,
            &mut self.next_actor_id,
        );
    }

    pub(in super::super::super) fn try_dispatch_direct(
        &mut self,
        key: UdpDirectSessionKey,
        mut managed: ManagedDirectUdpPacket,
        route: ResidentUdpRouteSelection,
        sniffed_domain: &str,
    ) {
        self.context.metrics.udp_session_dispatch_queued();
        managed.work = Some(ResidentUdpWorkGuard::new(
            self.context.metrics.clone(),
            ResidentUdpWorkStage::Processing,
        ));
        handle_direct_shard_packet(
            ResidentUdpDirectShardPacket {
                key,
                managed,
                route,
                sniffed_domain,
            },
            &self.context,
            &self.drivers,
            &mut self.direct_sessions,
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
                self.proxy_sessions.remove(session_key.as_ref());
            }
            ResidentUdpPinnedRoute::Direct { route, .. } => {
                let key =
                    UdpDirectSessionKey::new(tuple.peer, tuple.original_dst, route.final_mark);
                self.direct_sessions.remove(&key);
            }
            _ => {}
        }
    }

    pub(in super::super::super) fn poll_io(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut progress = false;
        if let Poll::Ready(Some(outcome)) = self.drivers.tasks.poll_join_next(cx) {
            match outcome {
                Ok(exit) => self.finish(exit),
                Err(_) => self.context.metrics.udp_session_actor_panicked(),
            }
            progress = true;
        }
        if let Poll::Ready(Some(exit)) = self.drivers.local.poll_next_unpin(cx) {
            self.finish(exit);
            progress = true;
        }
        if progress {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn finish(&mut self, (key, id, failed, _permit): Completion) {
        if failed {
            self.context.metrics.udp_session_actor_panicked();
        }
        match key {
            SessionKey::Direct(key) => finish_direct_session(&key, id, &mut self.direct_sessions),
            SessionKey::Proxy(key) => finish_proxy_session(&key, id, &mut self.proxy_sessions),
        }
    }

    pub(in super::super::super) async fn shutdown(
        mut self,
        deadline: impl Future<Output = ()>,
    ) -> bool {
        self.context.actor_stop.store(true, Ordering::Release);
        self.proxy_sessions.clear();
        self.direct_sessions.clear();
        let (panicked, timed_out) = self.drivers.drain(deadline).await;
        if timed_out > 0 {
            self.context.metrics.udp_session_shutdown_deadline_hit();
        }
        for _ in 0..panicked {
            self.context.metrics.udp_session_actor_panicked();
        }
        panicked == 0 && timed_out == 0
    }
}

impl Drivers {
    pub(super) async fn drain(&mut self, deadline: impl Future<Output = ()>) -> (usize, usize) {
        let mut failed = 0;
        let drain = async {
            while !self.tasks.is_empty() || !self.local.is_empty() {
                tokio::select! {
                    Some(result) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                        failed += usize::from(!matches!(result, Ok((_, _, false, _))));
                    }
                    Some((_,_,panic,_)) = self.local.next(), if !self.local.is_empty() => {
                        failed += usize::from(panic);
                    }
                }
            }
        };
        tokio::select! {
            biased;
            _ = drain => return (failed, 0),
            _ = deadline => {}
        }
        let timed_out = self.tasks.len() + self.local.len();
        self.local.clear();
        self.tasks.shutdown().await;
        (failed, timed_out)
    }
}

impl Drop for LocalSessions {
    fn drop(&mut self) {
        self.context.actor_stop.store(true, Ordering::Release);
    }
}

#[cfg(test)]
#[path = "../../../../../tests/unit/udp/manager/session_shards/drain.rs"]
mod drain_tests;
