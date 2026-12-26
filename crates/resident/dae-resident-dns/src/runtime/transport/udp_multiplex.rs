use super::ResidentDnsTransportError;
use std::collections::{HashMap, VecDeque};
use std::os::fd::AsRawFd;
use std::sync::{
    Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::Duration;

use crate::ResidentDnsUdpRuntimeConfig;
use dae_datapath::udp_io::{UdpSendMessage, try_sendmmsg};
use dae_resident_core::{
    ResidentDataplaneMetrics, ResidentUdpPayloadAdmission, ResidentUdpPayloadPermit,
};

use super::super::*;

pub const DNS_UDP_REQUEST_ID_SPACE: usize = (u16::MAX as usize) + 1;
pub(super) const ID_LOW_WATERMARK: usize = DNS_UDP_REQUEST_ID_SPACE / 4;
mod actor;
mod executor;
mod id_allocator;
mod id_pool;
use self::actor::run_udp_multiplex_actor;
#[cfg(all(test, feature = "dns-runtime-tests"))]
use self::actor::{
    expire_pending_udp_requests, handle_udp_multiplex_response, next_udp_multiplex_deadline,
    validate_and_restore_udp_multiplex_response,
};
pub use self::executor::ResidentDnsUdpActorExecutor;
pub use self::id_allocator::DnsRequestIdAllocator;

#[derive(Clone)]
pub struct ResidentDnsUdpMultiplexHandle {
    sender: tokio::sync::mpsc::Sender<UdpMultiplexRequest>,
    remaining_ids: Arc<AtomicUsize>,
    cancellations: Arc<UdpCancellations>,
    metrics: Arc<ResidentDataplaneMetrics>,
    payload_admission: ResidentUdpPayloadAdmission,
    _lifecycle: Arc<ResidentDnsUdpActorLifecycle>,
    #[cfg(all(test, feature = "dns-runtime-tests"))]
    attempts: usize,
    attempt_timeout: Duration,
}

pub struct ResidentDnsUdpActorLifecycle {
    stop: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

impl ResidentDnsUdpActorLifecycle {
    pub fn new() -> (Arc<Self>, tokio::sync::oneshot::Receiver<()>) {
        let (stop, stop_receiver) = tokio::sync::oneshot::channel();
        (
            Arc::new(Self {
                stop: Mutex::new(Some(stop)),
            }),
            stop_receiver,
        )
    }

    pub fn stop(&self) {
        let stop = self
            .stop
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(stop) = stop {
            let _ = stop.send(());
        }
    }
}

impl Drop for ResidentDnsUdpActorLifecycle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct ResidentDnsUdpActorCompletion {
    finished: AtomicBool,
    notify: tokio::sync::Notify,
}

impl ResidentDnsUdpActorCompletion {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            finished: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        })
    }

    pub fn finish(&self) {
        self.finished.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub async fn wait(&self, deadline: tokio::time::Instant) -> bool {
        loop {
            if self.finished.load(Ordering::Acquire) {
                return true;
            }
            let notified = self.notify.notified();
            if self.finished.load(Ordering::Acquire) {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.finished.load(Ordering::Acquire);
            }
        }
    }
}

struct UdpMultiplexActorMetricGuard {
    metrics: Arc<ResidentDataplaneMetrics>,
    fatal: bool,
}

impl Drop for UdpMultiplexActorMetricGuard {
    fn drop(&mut self) {
        self.metrics.dns_udp_actor_closed(self.fatal);
    }
}

pub struct ResidentDnsUdpActorRegistration<T> {
    pub handle: T,
    pub lifecycle: Weak<ResidentDnsUdpActorLifecycle>,
    pub completion: Arc<ResidentDnsUdpActorCompletion>,
    pub task: tokio::task::JoinHandle<bool>,
}

#[derive(Clone)]
struct UdpMultiplexActorConfig {
    remaining_ids: Arc<AtomicUsize>,
    queue_capacity: usize,
    pending_capacity: usize,
    inflight_window: usize,
    send_batch_limit: usize,
    attempt_timeout: Duration,
    idle_timeout: Option<Duration>,
    metrics: Arc<ResidentDataplaneMetrics>,
}

impl UdpMultiplexActorConfig {
    fn new(runtime: &ResidentDnsUdpRuntimeConfig, metrics: Arc<ResidentDataplaneMetrics>) -> Self {
        let pending_capacity = runtime.pending_limit.clamp(1, DNS_UDP_REQUEST_ID_SPACE);
        Self {
            remaining_ids: Arc::new(AtomicUsize::new(DNS_UDP_REQUEST_ID_SPACE)),
            queue_capacity: runtime.queue_depth.max(1),
            pending_capacity,
            inflight_window: runtime.inflight_window.clamp(1, pending_capacity),
            send_batch_limit: runtime.send_batch_limit.clamp(1, 32),
            attempt_timeout: runtime.attempt_timeout,
            idle_timeout: runtime.actor_idle_timeout,
            metrics,
        }
    }
}

struct UdpMultiplexRequest {
    ticket: Arc<AtomicU64>,
    payload: Vec<u8>,
    deadline: time::Instant,
    _payload_admission: ResidentUdpPayloadPermit,
    response: tokio::sync::oneshot::Sender<Result<Vec<u8>, ResidentDnsTransportError>>,
}

// The upstream ID is assigned by the actor, after enqueue. A drop before
// publication prevents admission. A later drop can target the exact generation.
const CANCELLED: u64 = u64::MAX;

struct UdpCancellations {
    notify: tokio::sync::Notify,
    queue: std::sync::Mutex<Vec<u64>>,
    limit: usize,
}

impl UdpCancellations {
    fn push(&self, ticket: u64) {
        let mut queue = self.queue.lock().unwrap_or_else(|err| err.into_inner());
        if queue.len() < self.limit {
            queue.push(ticket);
        } else if queue.len() == self.limit {
            // One extra entry marks overflow. The actor then sweeps closed
            // receivers once, even if multiple cancellation wakes coalesce.
            queue.push(CANCELLED);
        }
        drop(queue);
        self.notify.notify_one();
    }
}

struct UdpMultiplexCancellationGuard<'a> {
    cancellations: &'a UdpCancellations,
    ticket: Arc<AtomicU64>,
    response: tokio::sync::oneshot::Receiver<Result<Vec<u8>, ResidentDnsTransportError>>,
    armed: bool,
}

impl Drop for UdpMultiplexCancellationGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.response.close();
            let ticket = self.ticket.swap(CANCELLED, Ordering::AcqRel);
            if ticket != 0 {
                self.cancellations.push(ticket);
            }
        }
    }
}

struct PendingUdpRequest {
    upstream_id: u16,
    original_id: u16,
    generation: u64,
    deadline: time::Instant,
    questions: PendingQuestions,
    response: tokio::sync::oneshot::Sender<Result<Vec<u8>, ResidentDnsTransportError>>,
}

// A short single question needs neither a heap vector of questions nor
// a separate allocation for the name. Preserve every wire byte and use the
// general representation for long names and multi-question ASIS traffic.
const INLINE_NAME_BYTES: usize = 40;

enum PendingQuestions {
    One {
        name: [u8; INLINE_NAME_BYTES],
        len: u8,
        qtype: u16,
        qclass: u16,
    },
    Other(Vec<PendingDnsQuestion>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingDnsQuestion {
    qname_wire: Vec<u8>,
    qtype: u16,
    qclass: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingUdpDeadline {
    id: u16,
    generation: u64,
    deadline: time::Instant,
}

impl PendingDnsQuestion {
    fn matches(&self, qname_wire: &[u8], qtype: u16, qclass: u16) -> bool {
        self.qtype == qtype
            && self.qclass == qclass
            && self.qname_wire.eq_ignore_ascii_case(qname_wire)
    }
}

fn start_udp_multiplex_actor(
    target: SocketAddr,
    socket: tokio::net::UdpSocket,
    runtime: &ResidentDnsUdpRuntimeConfig,
    metrics: Arc<ResidentDataplaneMetrics>,
) -> ResidentDnsUdpActorRegistration<ResidentDnsUdpMultiplexHandle> {
    let config = UdpMultiplexActorConfig::new(runtime, Arc::clone(&metrics));
    let remaining_ids = Arc::clone(&config.remaining_ids);
    let (sender, receiver) = tokio::sync::mpsc::channel(config.queue_capacity);
    let cancellations = Arc::new(UdpCancellations {
        notify: tokio::sync::Notify::new(),
        queue: std::sync::Mutex::new(Vec::new()),
        limit: config.inflight_window,
    });
    let actor_cancellations = Arc::clone(&cancellations);
    let (lifecycle, stop_receiver) = ResidentDnsUdpActorLifecycle::new();
    let completion = ResidentDnsUdpActorCompletion::new();
    metrics.dns_udp_actor_opened();
    let task_metrics = Arc::clone(&metrics);
    let task = tokio::spawn(async move {
        let mut metric_guard = UdpMultiplexActorMetricGuard {
            metrics: task_metrics,
            fatal: false,
        };
        let fatal = run_udp_multiplex_actor(
            target,
            socket,
            receiver,
            stop_receiver,
            actor_cancellations,
            config,
        )
        .await;
        metric_guard.fatal = fatal;
        fatal
    });
    ResidentDnsUdpActorRegistration {
        handle: ResidentDnsUdpMultiplexHandle {
            sender,
            remaining_ids,
            cancellations,
            metrics,
            payload_admission: runtime.payload_admission.clone(),
            _lifecycle: Arc::clone(&lifecycle),
            #[cfg(all(test, feature = "dns-runtime-tests"))]
            attempts: runtime.attempts,
            attempt_timeout: runtime.attempt_timeout,
        },
        lifecycle: Arc::downgrade(&lifecycle),
        completion,
        task,
    }
}

impl ResidentDnsUdpMultiplexHandle {
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    pub(super) fn remaining_ids(&self) -> usize {
        self.remaining_ids.load(Ordering::Relaxed)
    }

    pub fn record_retry(&self) {
        self.metrics.dns_udp_retry();
    }

    pub fn record_recreated(&self) {
        self.metrics.dns_udp_forwarder_recreated();
    }

    pub async fn exchange_once_until(
        &self,
        payload: &[u8],
        request_deadline: time::Instant,
    ) -> Result<Vec<u8>, ResidentDnsTransportError> {
        let (response_tx, response_rx) = tokio::sync::oneshot::channel();
        let payload_admission = self.payload_admission.try_acquire(payload.len()).map_err(
            |error| {
                ResidentDnsTransportError::message(format!(
                    "DNS UDP queued payload byte limit reached: requested={}, current={}, limit={}",
                    error.requested, error.current, error.limit
                ))
            },
        )?;
        let attempt_deadline = request_deadline.min(time::Instant::now() + self.attempt_timeout);
        let ticket = Arc::new(AtomicU64::new(0));
        let queued = time::timeout_at(
            attempt_deadline,
            self.sender.send(UdpMultiplexRequest {
                ticket: Arc::clone(&ticket),
                payload: payload.to_vec(),
                deadline: attempt_deadline,
                _payload_admission: payload_admission,
                response: response_tx,
            }),
        )
        .await;
        match queued {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return Err(ResidentDnsTransportError::message(
                    "DNS UDP multiplex actor is closed",
                ));
            }
            Err(_) => {
                self.metrics.dns_udp_queue_wait_timeout();
                return Err(ResidentDnsTransportError::message(
                    "DNS UDP multiplex request queue wait timeout",
                ));
            }
        }
        let mut cancellation = UdpMultiplexCancellationGuard {
            cancellations: &self.cancellations,
            ticket,
            response: response_rx,
            armed: true,
        };
        let result = time::timeout_at(attempt_deadline, &mut cancellation.response).await;
        if result.is_ok() {
            cancellation.armed = false;
        }
        result
            .map_err(|_| {
                ResidentDnsTransportError::response_timeout("DNS UDP multiplex exchange timeout")
            })?
            .map_err(|_| {
                ResidentDnsTransportError::message("DNS UDP multiplex actor dropped response")
            })?
    }
}

fn dns_packet_id(payload: &[u8]) -> Result<u16, String> {
    let Some(id) = payload.get(0..2) else {
        return Err("DNS packet is too short to read request id".to_owned());
    };
    Ok(u16::from_be_bytes([id[0], id[1]]))
}

fn pending_dns_questions(request: &DnsPacketView<'_>) -> PendingQuestions {
    if request.question_count() == 1
        && let Some(question) = request.questions().next()
    {
        let wire = question.qname_wire();
        if wire.len() <= INLINE_NAME_BYTES {
            let mut name = [0; INLINE_NAME_BYTES];
            name[..wire.len()].copy_from_slice(wire);
            return PendingQuestions::One {
                name,
                len: wire.len() as u8,
                qtype: question.qtype(),
                qclass: question.qclass(),
            };
        }
    }
    PendingQuestions::Other(
        request
            .questions()
            .map(|question| PendingDnsQuestion {
                qname_wire: question.qname_wire().to_vec(),
                qtype: question.qtype(),
                qclass: question.qclass(),
            })
            .collect(),
    )
}

fn rewrite_dns_packet_id_in_place(payload: &mut [u8], id: u16) {
    if payload.len() >= 2 {
        payload[0..2].copy_from_slice(&id.to_be_bytes());
    }
}

async fn open_connected_dns_udp_socket(
    target: SocketAddr,
    mark: u32,
    socket_buffer_bytes: usize,
) -> Result<tokio::net::UdpSocket, String> {
    let bind = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket =
        std::net::UdpSocket::bind(bind).map_err(|err| format!("bind DNS UDP socket: {err}"))?;
    apply_udp_socket_buffer_tuning(socket.as_raw_fd(), socket_buffer_bytes);
    if mark != 0 {
        set_socket_mark(socket.as_raw_fd(), mark)
            .map_err(|err| format!("set DNS UDP SO_MARK {mark}: {err}"))?;
    }
    socket
        .set_nonblocking(true)
        .map_err(|err| format!("set DNS UDP nonblocking: {err}"))?;
    let socket = tokio::net::UdpSocket::from_std(socket)
        .map_err(|err| format!("adopt async DNS UDP socket: {err}"))?;
    socket
        .connect(target)
        .await
        .map_err(|err| format!("connect DNS UDP socket to {target}: {err}"))?;
    Ok(socket)
}

#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "../../../tests/unit/runtime/transport/udp_multiplex.rs"]
mod tests;

#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "../../../tests/unit/runtime/transport/udp_multiplex/helpers.rs"]
mod test_helpers;
#[cfg(all(test, feature = "dns-runtime-tests"))]
pub use self::test_helpers::open_udp_multiplex_handle;
#[cfg(all(test, feature = "dns-runtime-tests"))]
use self::test_helpers::open_udp_multiplex_handle_with_config;

#[cfg(any(test, feature = "test-support"))]
#[path = "../../../tests/support/runtime/transport/udp_multiplex/helpers.rs"]
mod test_support;
