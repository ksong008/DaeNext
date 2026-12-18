use serde_json::Value;
use std::ops::Deref;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::ResidentStopSignal;

use super::*;

mod dispatch;
mod reaper;
mod shutdown;
mod worker;

use self::reaper::UdpSessionReaper;
use self::shutdown::join_udp_tasks_until_deadline;
use self::worker::run_resident_udp_session_shard;

pub(super) type SharedUdpSniffedDomain = Option<Arc<str>>;

struct ResidentUdpProxyShardPacket {
    key: UdpSessionKey,
    managed: ManagedUdpPacket,
    route: ResidentUdpRouteSelection,
    sniffed_domain: SharedUdpSniffedDomain,
}

struct ResidentUdpDirectShardPacket {
    key: UdpDirectSessionKey,
    managed: ManagedDirectUdpPacket,
    route: ResidentUdpRouteSelection,
    sniffed_domain: SharedUdpSniffedDomain,
}

enum ResidentUdpShardPacket {
    RetireProxy(UdpSessionKey),
    RetireDirect(UdpDirectSessionKey),
    Proxy(ResidentUdpProxyShardPacket),
    Direct(ResidentUdpDirectShardPacket),
}

#[derive(Clone)]
struct ResidentUdpSessionShardContext {
    shared: Arc<UdpSessionSharedContext>,
    admission: Arc<ResidentUdpSessionAdmission>,
    session_queue_depth: usize,
    cleanup_queue_depth: usize,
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
    actor_stop: SharedResidentStopSignal,
    stops: Vec<oneshot::Sender<time::Instant>>,
    tasks: Vec<JoinHandle<Value>>,
}

impl ResidentUdpSessionShardPool {
    pub(super) fn start(
        runtime_config: &ResidentUdpRuntimeConfig,
        event_file: PathBuf,
        event_lock: Arc<Mutex<()>>,
        metrics: Arc<ResidentDataplaneMetrics>,
        udp_reply: UdpReplyHandle,
        active_sessions: Arc<AtomicUsize>,
        session_admission: Arc<ResidentUdpSessionAdmission>,
        hysteria2_owner_registry: Option<Hysteria2OwnerRegistryHandle>,
        tuic_owner_registry: Option<TuicOwnerRegistryHandle>,
        juicity_owner_registry: Option<JuicityOwnerRegistryHandle>,
        anytls_owner_registry: Option<AnyTlsOwnerRegistryHandle>,
    ) -> Self {
        let shard_count = runtime_config.runtime_shards.max(1);
        let queue_depth = runtime_config.per_shard_dispatch_queue_depth();
        let actor_stop = ResidentStopSignal::shared();
        let shared = Arc::new(UdpSessionSharedContext {
            event_file: event_file.clone(),
            event_lock: Arc::clone(&event_lock),
            metrics: Arc::clone(&metrics),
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
        let mut senders = Vec::with_capacity(shard_count);
        let mut stops = Vec::with_capacity(shard_count);
        let mut tasks = Vec::with_capacity(shard_count);
        for shard_index in 0..shard_count {
            let (sender, receiver) = mpsc::channel(queue_depth);
            let (stop, stop_receiver) = oneshot::channel();
            let shard_context = context.clone();
            tasks.push(tokio::spawn(async move {
                run_resident_udp_session_shard(shard_index, receiver, stop_receiver, shard_context)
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
            actor_stop,
            stops,
            tasks,
        }
    }

    pub(super) fn handle(&self) -> ResidentUdpSessionShardHandle {
        self.handle.clone()
    }

    pub(super) async fn shutdown(mut self, deadline: time::Instant) -> Value {
        self.handle.closing.store(true, Ordering::Release);
        self.actor_stop.store(true, Ordering::Release);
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
mod tests {
    use std::time::Duration;

    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test]
    async fn dropping_session_shard_pool_aborts_shards() {
        struct DropSignal(Option<oneshot::Sender<()>>);

        impl Drop for DropSignal {
            fn drop(&mut self) {
                let _ = self.0.take().expect("drop signal sender").send(());
            }
        }

        let (signal_tx, signal_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _signal = DropSignal(Some(signal_tx));
            std::future::pending::<()>().await;
            Value::Null
        });
        tokio::task::yield_now().await;

        let pool = ResidentUdpSessionShardPool {
            handle: ResidentUdpSessionShardHandle {
                senders: Arc::new(Vec::new()),
                closing: Arc::new(AtomicBool::new(false)),
                metrics: Arc::new(ResidentDataplaneMetrics::default()),
                event_file: PathBuf::new(),
                event_lock: Arc::new(Mutex::new(())),
            },
            actor_stop: ResidentStopSignal::shared(),
            stops: Vec::new(),
            tasks: vec![task],
        };
        drop(pool);

        assert!(
            time::timeout(Duration::from_secs(1), signal_rx)
                .await
                .is_ok()
        );
    }
}
