use serde_json::Value;
use std::ops::Deref;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::ResidentStopSignal;

use super::*;

mod dispatch;
mod ingress;
pub(super) use worker::LocalSessions;
mod shutdown;
mod worker;

use self::ingress::run_resident_udp_session_shard;
use self::shutdown::join_udp_tasks_until_deadline;

pub(super) type SharedUdpSniffedDomain = Option<Arc<str>>;

// Dispatch stays on this shard. Only a new driver and the session table
// retain the pin's identity beyond this call.
struct ResidentUdpProxyShardPacket<'a> {
    key: &'a Arc<UdpSessionKey>,
    upstream: &'a Arc<UdpSessionUpstream>,
    managed: ManagedUdpPacket,
    route: ResidentUdpRouteSelection,
    sniffed_domain: &'a str,
}

struct ResidentUdpDirectShardPacket<'a> {
    key: UdpDirectSessionKey,
    managed: ManagedDirectUdpPacket,
    route: ResidentUdpRouteSelection,
    sniffed_domain: &'a str,
}

struct ResidentUdpShardPacket {
    packet: UdpOriginalDstPacket,
    _work: ResidentUdpWorkGuard,
}

#[derive(Clone)]
struct ResidentUdpSessionShardContext {
    shared: Arc<UdpSessionSharedContext>,
    admission: Arc<ResidentUdpSessionAdmission>,
    session_queue_depth: usize,
    udp_cold_start: bool,
}

impl Deref for ResidentUdpSessionShardContext {
    type Target = UdpSessionSharedContext;

    fn deref(&self) -> &Self::Target {
        &self.shared
    }
}

#[derive(Clone)]
pub(super) struct ResidentUdpSessionShardHandle {
    senders: Arc<Vec<mpsc::Sender<ResidentUdpShardPacket>>>,
    closing: Arc<AtomicBool>,
    metrics: Arc<ResidentDataplaneMetrics>,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
}

pub(super) struct ResidentUdpSessionShardPool {
    handle: ResidentUdpSessionShardHandle,
    maintenance: tokio::sync::watch::Sender<()>,
    stops: Vec<oneshot::Sender<time::Instant>>,
    tasks: Vec<JoinHandle<Value>>,
}

impl ResidentUdpSessionShardPool {
    pub(super) fn start(
        runtime_config: &ResidentUdpRuntimeConfig,
        event_file: PathBuf,
        event_lock: Arc<Mutex<()>>,
        metrics: Arc<ResidentDataplaneMetrics>,
        registry: Arc<GenerationRegistry>,
    ) -> Self {
        let shard_count = runtime_config.runtime_shards.max(1);
        let queue_depth = runtime_config.per_shard_dispatch_queue_depth();
        let (maintenance, _) = tokio::sync::watch::channel(());
        let mut senders = Vec::with_capacity(shard_count);
        let mut stops = Vec::with_capacity(shard_count);
        let mut tasks = Vec::with_capacity(shard_count);
        for pins in UdpGenerationPins::split(runtime_config.profile, shard_count) {
            let (sender, receiver) = mpsc::channel(queue_depth);
            let (stop, stop_receiver) = oneshot::channel();
            let registry = registry.clone();
            let maintenance_rx = maintenance.subscribe();
            tasks.push(tokio::spawn(async move {
                run_resident_udp_session_shard(
                    receiver,
                    stop_receiver,
                    registry,
                    maintenance_rx,
                    pins,
                    HashMap::new(),
                )
                .await
            }));
            senders.push(sender);
            stops.push(stop);
        }
        let handle = ResidentUdpSessionShardHandle {
            senders: Arc::new(senders),
            closing: Arc::new(AtomicBool::new(false)),
            metrics,
            event_file,
            event_lock,
        };
        Self {
            handle,
            maintenance,
            stops,
            tasks,
        }
    }

    pub(super) fn maintain(&self) {
        self.maintenance.send_replace(());
    }

    pub(super) fn handle(&self) -> ResidentUdpSessionShardHandle {
        self.handle.clone()
    }

    pub(super) async fn shutdown(mut self, deadline: time::Instant) -> Value {
        self.handle.closing.store(true, Ordering::Release);

        let actor_deadline = deadline
            .checked_sub(RESIDENT_RUNTIME_FORCED_TASK_JOIN_GRACE)
            .unwrap_or(deadline);
        for stop in self.stops.drain(..) {
            let _ = stop.send(actor_deadline);
        }
        let started = Instant::now();
        let (joined, panicked, timed_out) =
            join_udp_tasks_until_deadline(&mut self.tasks, deadline).await;
        if timed_out > 0 {
            self.handle.metrics.udp_session_shutdown_deadline_hit();
        }
        json!({
            "status": if panicked == 0 && timed_out == 0 { "pass" } else { "fail" },
            "shardCount": self.handle.senders.len(),
            "joined": joined,
            "panicked": panicked,
            "timedOut": timed_out,
            "elapsedMs": started.elapsed().as_millis(),
        })
    }
}

impl Drop for ResidentUdpSessionShardPool {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/manager/session_shards.rs"]
mod tests;
