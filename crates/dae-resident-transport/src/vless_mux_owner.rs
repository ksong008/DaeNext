mod build;
mod session;

use build::build_vless_mux_physical;

use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
#[cfg(any(test, feature = "test-support"))]
use std::thread::JoinHandle;
use std::time::Instant;

use crate::owner_cleanup::cleanup_lock;
use crate::owner_key::{OwnerKeyPin, OwnerKeyUsage};
use crate::owner_metrics::update_high_water;

use bytes::Bytes;
use dae_outbound_core::vmess::VMessMetadata;
use dae_outbound_stream::mux::{
    MUX_MAX_DATAGRAM_BYTES, MuxFrame, MuxFrameDecoder, MuxFrameOptions, OPTION_DATA,
    SESSION_STATUS_END, SESSION_STATUS_KEEP, SESSION_STATUS_KEEPALIVE, SESSION_STATUS_NEW,
    mux_end_frame, mux_error_frame, mux_new_datagram_frame, mux_new_frame,
};
use dae_outbound_stream::vless::{VlessEncryptedStream, packet};
use dae_runtime_control::{AbsoluteDeadline, OwnerGeneration};
use serde_json::{Value, json};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time;

use crate::transport_identity::resident_transport_binding_identity_digest;
use crate::{AsyncResidentTlsClient, VlessCarrierIo};
#[cfg(test)]
use dae_resident_core::ResidentRuntimeProfile;
use dae_resident_core::{
    PooledBuffer, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, SharedResidentStopSignal,
    VLESS_RESPONSE_VERSION, VlessMuxOwnerResourceProfile,
};
use dae_resident_model::{ResidentProtocolShape, ResidentProxyBinding, ResidentStreamWrapperPlan};

const VLESS_MUX_TRANSPORT_IDENTITY_DOMAIN: &[u8] = b"dae/vless-mux-transport-owner/v1";

static VLESS_MUX_TRANSPORT_GENERATIONS: OnceLock<
    Mutex<HashMap<u64, Weak<VlessMuxGenerationOwner>>>,
> = OnceLock::new();

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct VlessMuxTransportKey {
    generation: OwnerGeneration,
    digest: [u8; 32],
    xudp: bool,
}

impl VlessMuxTransportKey {
    fn for_binding(binding: &ResidentProxyBinding) -> Self {
        Self {
            generation: binding.runtime_generation(),
            digest: resident_transport_binding_identity_digest(
                VLESS_MUX_TRANSPORT_IDENTITY_DOMAIN,
                binding,
            ),
            xudp: false,
        }
    }
}

impl std::fmt::Debug for VlessMuxTransportKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VlessMuxTransportKey")
            .field("generation", &self.generation)
            .field("digest", &"<redacted>")
            .finish()
    }
}

#[derive(Default)]
struct VlessMuxOwnerMetrics {
    reserved_physical: AtomicUsize,
    high_water_reserved_physical: AtomicUsize,
    active_physical: AtomicUsize,
    high_water_physical: AtomicUsize,
    active_logical: AtomicUsize,
    high_water_logical: AtomicUsize,
    current_logical_buffer_bytes: AtomicUsize,
    high_water_logical_buffer_bytes: AtomicUsize,
    idle_physical: AtomicUsize,
    high_water_idle: AtomicUsize,
    active_builds: AtomicUsize,
    cumulative_builds: AtomicU64,
    cumulative_build_failures: AtomicU64,
    cumulative_reuses: AtomicU64,
    cumulative_sid_allocations: AtomicU64,
    cumulative_retirements: AtomicU64,
    cumulative_idle_expirations: AtomicU64,
    cumulative_capacity_waits: AtomicU64,
    cumulative_unknown_sid_frames: AtomicU64,
    cumulative_late_sid_frames: AtomicU64,
    cumulative_server_new_rejections: AtomicU64,
    cumulative_logical_queue_rejections: AtomicU64,
    cumulative_physical_failures: AtomicU64,
    owner_limit_rejections: AtomicU64,
    physical_limit_rejections: AtomicU64,
    command_queue_rejections: AtomicU64,
    shutdown_timed_out: AtomicBool,
}

impl VlessMuxOwnerMetrics {
    fn physical_opened(&self) {
        let current = self.active_physical.fetch_add(1, Ordering::Relaxed) + 1;
        update_high_water(&self.high_water_physical, current);
    }

    fn physical_closed(&self) {
        self.active_physical.fetch_sub(1, Ordering::Relaxed);
    }

    fn logical_opened(&self, charged_buffer_bytes: usize) {
        let current = self.active_logical.fetch_add(1, Ordering::Relaxed) + 1;
        update_high_water(&self.high_water_logical, current);
        let current_bytes = self
            .current_logical_buffer_bytes
            .fetch_add(charged_buffer_bytes, Ordering::Relaxed)
            .saturating_add(charged_buffer_bytes);
        update_high_water(&self.high_water_logical_buffer_bytes, current_bytes);
    }

    fn logical_closed(&self, charged_buffer_bytes: usize) {
        self.active_logical.fetch_sub(1, Ordering::Relaxed);
        self.current_logical_buffer_bytes
            .fetch_sub(charged_buffer_bytes, Ordering::Relaxed);
    }

    fn idle_opened(&self) {
        let current = self.idle_physical.fetch_add(1, Ordering::Relaxed) + 1;
        update_high_water(&self.high_water_idle, current);
    }

    fn idle_closed(&self) {
        self.idle_physical.fetch_sub(1, Ordering::Relaxed);
    }
}

struct VlessMuxTransportPool {
    usage: Arc<OwnerKeyUsage>,
    physical: Mutex<Vec<Arc<VlessMuxPhysicalHandle>>>,
    physical_count: AtomicUsize,
    acquisition_gate: tokio::sync::Mutex<()>,
}

impl VlessMuxTransportPool {
    fn new(quiescent: Arc<tokio::sync::Notify>) -> Self {
        Self {
            usage: OwnerKeyUsage::new(quiescent),
            physical: Mutex::new(Vec::new()),
            physical_count: AtomicUsize::new(0),
            acquisition_gate: tokio::sync::Mutex::new(()),
        }
    }
}

struct VlessMuxGenerationOwner {
    generation: OwnerGeneration,
    closing: AtomicBool,
    runtime: tokio::runtime::Handle,
    runtime_worker_threads: usize,
    uses_shared_data_plane_executor: bool,
    pools: Mutex<HashMap<VlessMuxTransportKey, Arc<VlessMuxTransportPool>>>,
    quiescent: Arc<tokio::sync::Notify>,
    builds: Mutex<HashMap<u64, tokio::task::AbortHandle>>,
    resources: VlessMuxOwnerResourceProfile,
    metrics: Arc<VlessMuxOwnerMetrics>,
    changed: tokio::sync::Notify,
    next_build_id: AtomicU64,
    next_physical_id: AtomicU64,
}

#[allow(clippy::large_enum_variant)]
enum VlessMuxCarrier {
    Plain(AsyncResidentTlsClient),
    Encrypted(VlessEncryptedStream<Box<dyn VlessCarrierIo>>),
}

struct VlessMuxPhysicalIo {
    carrier: VlessMuxCarrier,
    vision: Option<VisionMuxFraming>,
}

struct VisionMuxFraming {
    uuid_sent: bool,
    unpadder: crate::VisionUnpadder,
}

impl VlessMuxPhysicalIo {
    async fn write_frame(&mut self, payload: &[u8]) -> std::io::Result<()> {
        if let Some(vision) = &mut self.vision {
            let padded = crate::vision_padding_block(
                payload,
                dae_resident_core::VISION_COMMAND_CONTINUE,
                vision.unpadder.user_uuid,
                &mut vision.uuid_sent,
                false,
            );
            self.carrier.write_frame(&padded).await
        } else {
            self.carrier.write_frame(payload).await
        }
    }
}

impl VlessMuxCarrier {
    async fn write_frame(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.write_all(payload).await?;
        self.flush().await
    }
}

impl AsyncRead for VlessMuxCarrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(client) => Pin::new(client).poll_read(cx, target),
            Self::Encrypted(client) => Pin::new(client).poll_read(cx, target),
        }
    }
}

impl AsyncWrite for VlessMuxCarrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(client) => Pin::new(client).poll_write(cx, payload),
            Self::Encrypted(client) => Pin::new(client).poll_write(cx, payload),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(client) => Pin::new(client).poll_flush(cx),
            Self::Encrypted(client) => Pin::new(client).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(client) => Pin::new(client).poll_shutdown(cx),
            Self::Encrypted(client) => Pin::new(client).poll_shutdown(cx),
        }
    }
}

#[derive(Clone)]
pub struct VlessMuxGenerationOwnerHandle {
    owner: Arc<VlessMuxGenerationOwner>,
}

impl VlessMuxGenerationOwnerHandle {
    pub fn metrics_snapshot(&self) -> Value {
        // Poisoned locks are recovered via into_inner: the critical sections
        // below are pure state access, so a single panic must not permanently
        // wedge the mux owner.
        let pools = self
            .owner
            .pools
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let physical = pools
            .values()
            .map(|pool| cleanup_lock(&pool.physical).len())
            .sum::<usize>();
        let registered_build_tasks = self
            .owner
            .builds
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let owner_state_bytes_lower_bound = pools
            .len()
            .saturating_mul(
                std::mem::size_of::<VlessMuxTransportKey>()
                    .saturating_add(std::mem::size_of::<VlessMuxTransportPool>()),
            )
            .saturating_add(physical.saturating_mul(std::mem::size_of::<VlessMuxPhysicalHandle>()))
            .saturating_add(
                registered_build_tasks.saturating_mul(
                    std::mem::size_of::<u64>()
                        .saturating_add(std::mem::size_of::<tokio::task::AbortHandle>()),
                ),
            );
        json!({
            "schemaVersion": 1,
            "owner": "generation-vless-mux-transport-owner",
            "generation": self.owner.generation.get(),
            "closing": self.owner.closing.load(Ordering::Acquire),
            "executor": if self.owner.uses_shared_data_plane_executor {
                "process-owned-shared-multi-thread"
            } else if self.owner.runtime_worker_threads == 1 {
                "current-thread"
            } else {
                "multi-thread"
            },
            "sharedDataPlaneExecutor": self.owner.uses_shared_data_plane_executor,
            "runtimeWorkerThreads": self.owner.runtime_worker_threads,
            "registeredKeys": pools.len(),
            "registeredPhysicalConnections": physical,
            "registeredBuildTasks": registered_build_tasks,
            "reservedPhysicalConnections": self.owner.metrics.reserved_physical.load(Ordering::Relaxed),
            "highWaterReservedPhysicalConnections": self.owner.metrics.high_water_reserved_physical.load(Ordering::Relaxed),
            "activePhysicalConnections": self.owner.metrics.active_physical.load(Ordering::Relaxed),
            "highWaterPhysicalConnections": self.owner.metrics.high_water_physical.load(Ordering::Relaxed),
            "activeLogicalStreams": self.owner.metrics.active_logical.load(Ordering::Relaxed),
            "highWaterLogicalStreams": self.owner.metrics.high_water_logical.load(Ordering::Relaxed),
            "currentLogicalBufferBytes": self.owner.metrics.current_logical_buffer_bytes.load(Ordering::Relaxed),
            "highWaterLogicalBufferBytes": self.owner.metrics.high_water_logical_buffer_bytes.load(Ordering::Relaxed),
            "idlePhysicalConnections": self.owner.metrics.idle_physical.load(Ordering::Relaxed),
            "highWaterIdlePhysicalConnections": self.owner.metrics.high_water_idle.load(Ordering::Relaxed),
            "activeBuilds": self.owner.metrics.active_builds.load(Ordering::Relaxed),
            "cumulativeBuilds": self.owner.metrics.cumulative_builds.load(Ordering::Relaxed),
            "cumulativeBuildFailures": self.owner.metrics.cumulative_build_failures.load(Ordering::Relaxed),
            "cumulativeReuses": self.owner.metrics.cumulative_reuses.load(Ordering::Relaxed),
            "cumulativeSidAllocations": self.owner.metrics.cumulative_sid_allocations.load(Ordering::Relaxed),
            "cumulativeRetirements": self.owner.metrics.cumulative_retirements.load(Ordering::Relaxed),
            "cumulativeIdleExpirations": self.owner.metrics.cumulative_idle_expirations.load(Ordering::Relaxed),
            "cumulativeCapacityWaits": self.owner.metrics.cumulative_capacity_waits.load(Ordering::Relaxed),
            "cumulativeUnknownSidFrames": self.owner.metrics.cumulative_unknown_sid_frames.load(Ordering::Relaxed),
            "cumulativeLateSidFrames": self.owner.metrics.cumulative_late_sid_frames.load(Ordering::Relaxed),
            "cumulativeServerNewRejections": self.owner.metrics.cumulative_server_new_rejections.load(Ordering::Relaxed),
            "cumulativeLogicalQueueRejections": self.owner.metrics.cumulative_logical_queue_rejections.load(Ordering::Relaxed),
            "cumulativePhysicalFailures": self.owner.metrics.cumulative_physical_failures.load(Ordering::Relaxed),
            "ownerLimitRejections": self.owner.metrics.owner_limit_rejections.load(Ordering::Relaxed),
            "physicalLimitRejections": self.owner.metrics.physical_limit_rejections.load(Ordering::Relaxed),
            "commandQueueRejections": self.owner.metrics.command_queue_rejections.load(Ordering::Relaxed),
            "ownerStateBytesLowerBound": owner_state_bytes_lower_bound,
            "admissionEnforced": true,
            "shutdownTimedOut": self.owner.metrics.shutdown_timed_out.load(Ordering::Relaxed),
            "budget": {
                "owners": self.owner.resources.owner_limit(),
                "physicalConnections": self.owner.resources.physical_connection_limit(),
                "physicalConnectionsPerOwner": self.owner.resources.physical_connections_per_owner(),
                "logicalStreamsPerPhysical": self.owner.resources.logical_streams_per_physical(),
                "cumulativeLogicalStreamsPerPhysical": self.owner.resources.cumulative_logical_streams_per_physical(),
                "commandQueueDepth": self.owner.resources.command_queue_depth(),
                "logicalEventQueueDepth": self.owner.resources.logical_event_queue_depth(),
                "logicalBufferBytesPerDirection": self.owner.resources.logical_buffer_bytes(),
                "frameBytes": self.owner.resources.frame_bytes(),
                "sidQuarantineLimit": self.owner.resources.sid_quarantine_limit(),
                "sidQuarantineTtlMs": self.owner.resources.sid_quarantine_ttl().as_millis(),
                "idleTimeoutMs": self.owner.resources.idle_timeout().as_millis(),
            },
        })
    }
}

struct VlessMuxPhysicalHandle {
    stop: SharedResidentStopSignal,
    instance_id: u64,
    sender: mpsc::Sender<VlessMuxPhysicalCommand>,
    logical_stream_limit: usize,
    active_logical: AtomicUsize,
    cumulative_logical: AtomicUsize,
    accepting: AtomicBool,
    closed: AtomicBool,
    idle: AtomicBool,
    idle_since: Mutex<Instant>,
    abort: OnceLock<tokio::task::AbortHandle>,
    metrics: Arc<VlessMuxOwnerMetrics>,
}

impl VlessMuxPhysicalHandle {
    fn reserve_logical(
        self: &Arc<Self>,
        owner: &Arc<VlessMuxGenerationOwner>,
        key_pin: &OwnerKeyPin,
    ) -> Option<VlessMuxLogicalPermit> {
        // Serialize the zero-to-one transition with the final release,
        // idle expiry and real driver teardown (pool -> idle_since order).
        let _idle_since = cleanup_lock(&self.idle_since);
        if self.closed.load(Ordering::Acquire) || !self.accepting.load(Ordering::Acquire) {
            return None;
        }
        let active = self.active_logical.load(Ordering::Relaxed);
        if active
            >= self
                .logical_stream_limit
                .min(owner.resources.logical_streams_per_physical())
        {
            return None;
        }
        self.active_logical.fetch_add(1, Ordering::AcqRel);
        let cumulative = self.cumulative_logical.fetch_add(1, Ordering::AcqRel) + 1;
        if cumulative >= owner.resources.cumulative_logical_streams_per_physical() {
            self.accepting.store(false, Ordering::Release);
        }
        if self.idle.swap(false, Ordering::AcqRel) {
            owner.metrics.idle_closed();
            owner
                .metrics
                .cumulative_reuses
                .fetch_add(1, Ordering::Relaxed);
        }
        let charged_buffer_bytes = owner.resources.logical_buffer_bytes().saturating_mul(2);
        owner.metrics.logical_opened(charged_buffer_bytes);
        Some(VlessMuxLogicalPermit {
            _key_pin: key_pin.clone(),
            physical: Arc::downgrade(self),
            owner: Arc::downgrade(owner),
            charged_buffer_bytes,
        })
    }

    fn close(&self) {
        let _ = self.sender.try_send(VlessMuxPhysicalCommand::Close);
    }
}

struct VlessMuxLogicalPermit {
    _key_pin: OwnerKeyPin,
    physical: Weak<VlessMuxPhysicalHandle>,
    owner: Weak<VlessMuxGenerationOwner>,
    charged_buffer_bytes: usize,
}

impl Drop for VlessMuxLogicalPermit {
    fn drop(&mut self) {
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        owner.metrics.logical_closed(self.charged_buffer_bytes);
        let Some(physical) = self.physical.upgrade() else {
            return;
        };
        let mut idle_since = cleanup_lock(&physical.idle_since);
        let previous = physical.active_logical.fetch_sub(1, Ordering::AcqRel);
        if previous != 1 {
            owner.changed.notify_waiters();
            return;
        }
        #[cfg(test)]
        key_tests::after_last_release();
        // A pending open may outlive its driver; never resurrect its idle gauge.
        if !physical.closed.load(Ordering::Acquire) {
            *idle_since = Instant::now();
            if !physical.idle.swap(true, Ordering::AcqRel) {
                owner.metrics.idle_opened();
            }
        }
        drop(idle_since);
        if !physical.accepting.load(Ordering::Acquire) {
            physical.close();
        }
        owner.changed.notify_waiters();
    }
}

struct VlessMuxPhysicalCapacityGuard {
    owner: Weak<VlessMuxGenerationOwner>,
    pool: Weak<VlessMuxTransportPool>,
    key_pin: OwnerKeyPin,
}

impl Drop for VlessMuxPhysicalCapacityGuard {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.upgrade() {
            pool.physical_count.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(owner) = self.owner.upgrade() {
            owner
                .metrics
                .reserved_physical
                .fetch_sub(1, Ordering::Relaxed);
            owner.changed.notify_waiters();
        }
    }
}

struct VlessMuxPhysicalMetricGuard {
    physical: Arc<VlessMuxPhysicalHandle>,
    owner: Arc<VlessMuxGenerationOwner>,
    _capacity: VlessMuxPhysicalCapacityGuard,
}

impl Drop for VlessMuxPhysicalMetricGuard {
    fn drop(&mut self) {
        {
            let _idle_since = cleanup_lock(&self.physical.idle_since);
            self.physical.closed.store(true, Ordering::Release);
            if self.physical.idle.swap(false, Ordering::AcqRel) {
                self.owner.metrics.idle_closed();
            }
        }
        self.owner.metrics.physical_closed();
        self.owner.changed.notify_waiters();
    }
}

struct VlessMuxBuildGuard {
    _key_pin: OwnerKeyPin,
    owner: Arc<VlessMuxGenerationOwner>,
    build_id: u64,
}

impl Drop for VlessMuxBuildGuard {
    fn drop(&mut self) {
        self.owner
            .metrics
            .active_builds
            .fetch_sub(1, Ordering::Relaxed);
        cleanup_lock(&self.owner.builds).remove(&self.build_id);
        self.owner.changed.notify_waiters();
    }
}

pub struct VlessMuxLogicalStream {
    stream: DuplexStream,
    sid: u16,
    physical_instance_id: u64,
    tls_underlay: &'static str,
    failure: Arc<OnceLock<String>>,
    eof_observed: bool,
}

impl VlessMuxLogicalStream {
    pub fn sid(&self) -> u16 {
        self.sid
    }

    pub fn physical_instance_id(&self) -> u64 {
        self.physical_instance_id
    }

    pub fn tls_underlay(&self) -> &'static str {
        self.tls_underlay
    }
}

impl AsyncRead for VlessMuxLogicalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        match Pin::new(&mut self.stream).poll_read(context, buffer) {
            Poll::Ready(Ok(())) if buffer.filled().len() == before && !self.eof_observed => {
                self.eof_observed = true;
                if let Some(error) = self.failure.get() {
                    Poll::Ready(Err(std::io::Error::other(error.clone())))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            result => result,
        }
    }
}

impl AsyncWrite for VlessMuxLogicalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, buffer)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

struct VlessMuxOpenCommand {
    target: String,
    first_datagram: Option<Bytes>,
    deadline: AbsoluteDeadline,
    permit: VlessMuxLogicalPermit,
    response: oneshot::Sender<Result<VlessMuxLogicalStream, String>>,
}

enum VlessMuxPhysicalCommand {
    Open(VlessMuxOpenCommand),
    Payload { sid: u16, payload: Bytes },
    LocalEnd { sid: u16 },
    LogicalFault { sid: u16, error: String },
    Close,
}

#[cfg(any(test, feature = "test-support"))]
pub fn start_vless_mux_generation_owner(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
) -> Result<(VlessMuxGenerationOwnerHandle, JoinHandle<()>), String> {
    start_vless_mux_generation_owner_with_resources(
        generation,
        stop,
        thread_stack_bytes,
        runtime_worker_threads,
        VlessMuxOwnerResourceProfile::selected(),
    )
}

#[cfg(any(test, feature = "test-support"))]
pub fn start_vless_mux_generation_owner_for_test(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
    resources: VlessMuxOwnerResourceProfile,
) -> Result<(VlessMuxGenerationOwnerHandle, JoinHandle<()>), String> {
    start_vless_mux_generation_owner_with_resources(
        generation,
        stop,
        thread_stack_bytes,
        runtime_worker_threads,
        resources,
    )
}

#[cfg(any(test, feature = "test-support"))]
fn start_vless_mux_generation_owner_with_resources(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
    resources: VlessMuxOwnerResourceProfile,
) -> Result<(VlessMuxGenerationOwnerHandle, JoinHandle<()>), String> {
    let runtime_worker_threads = runtime_worker_threads.max(1);
    let runtime = if runtime_worker_threads == 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(runtime_worker_threads)
            .thread_name("resident-vless-mux-runtime")
            .thread_stack_size(thread_stack_bytes)
            .enable_io()
            .enable_time()
            .build()
    }
    .map_err(|error| format!("build VLESS mux owner runtime: {error}"))?;
    let owner = Arc::new(VlessMuxGenerationOwner {
        generation: OwnerGeneration::new(generation),
        closing: AtomicBool::new(false),
        runtime: runtime.handle().clone(),
        runtime_worker_threads,
        uses_shared_data_plane_executor: false,
        pools: Mutex::new(HashMap::new()),
        quiescent: Arc::new(tokio::sync::Notify::new()),
        builds: Mutex::new(HashMap::new()),
        resources,
        metrics: Arc::new(VlessMuxOwnerMetrics::default()),
        changed: tokio::sync::Notify::new(),
        next_build_id: AtomicU64::new(1),
        next_physical_id: AtomicU64::new(1),
    });
    register_vless_mux_generation(&owner)?;
    let thread_owner = Arc::clone(&owner);
    let thread = std::thread::Builder::new()
        .name(format!("resident-vless-mux-owner-{generation}"))
        .stack_size(thread_stack_bytes)
        .spawn(move || {
            runtime.block_on(async move {
                let mut janitor = time::interval(thread_owner.resources.idle_janitor_interval());
                janitor.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
                let mut stop_listener = stop.listener();
                loop {
                    tokio::select! {
                        _ = stop_listener.cancelled() => break,
                        _ = janitor.tick() => prune_vless_mux_owner(&thread_owner),
                        _ = thread_owner.quiescent.notified() => prune_empty_vless_mux_keys(&mut cleanup_lock(&thread_owner.pools)),
                    }
                }
                thread_owner.closing.store(true, Ordering::Release);
                unregister_vless_mux_generation(&thread_owner);
                cleanup_vless_mux_owner(&thread_owner).await;
            });
        })
        .map_err(|error| {
            unregister_vless_mux_generation(&owner);
            format!("spawn VLESS mux owner runtime: {error}")
        })?;
    Ok((VlessMuxGenerationOwnerHandle { owner }, thread))
}

pub fn start_vless_mux_generation_owner_on(
    runtime: &tokio::runtime::Handle,
    generation: u64,
    stop: SharedResidentStopSignal,
    runtime_worker_threads: usize,
) -> Result<(VlessMuxGenerationOwnerHandle, tokio::task::JoinHandle<()>), String> {
    let owner = Arc::new(VlessMuxGenerationOwner {
        generation: OwnerGeneration::new(generation),
        closing: AtomicBool::new(false),
        runtime: runtime.clone(),
        runtime_worker_threads: runtime_worker_threads.max(1),
        uses_shared_data_plane_executor: true,
        pools: Mutex::new(HashMap::new()),
        quiescent: Arc::new(tokio::sync::Notify::new()),
        builds: Mutex::new(HashMap::new()),
        resources: VlessMuxOwnerResourceProfile::selected(),
        metrics: Arc::new(VlessMuxOwnerMetrics::default()),
        changed: tokio::sync::Notify::new(),
        next_build_id: AtomicU64::new(1),
        next_physical_id: AtomicU64::new(1),
    });
    register_vless_mux_generation(&owner)?;
    let task_owner = Arc::clone(&owner);
    let task = runtime.spawn(async move {
        let mut janitor = time::interval(task_owner.resources.idle_janitor_interval());
        janitor.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let mut stop_listener = stop.listener();
        loop {
            tokio::select! {
                _ = stop_listener.cancelled() => break,
                _ = janitor.tick() => prune_vless_mux_owner(&task_owner),
                _ = task_owner.quiescent.notified() => prune_empty_vless_mux_keys(&mut cleanup_lock(&task_owner.pools)),
            }
        }
        task_owner.closing.store(true, Ordering::Release);
        unregister_vless_mux_generation(&task_owner);
        cleanup_vless_mux_owner(&task_owner).await;
    });
    Ok((VlessMuxGenerationOwnerHandle { owner }, task))
}

fn register_vless_mux_generation(owner: &Arc<VlessMuxGenerationOwner>) -> Result<(), String> {
    let mut generations = VLESS_MUX_TRANSPORT_GENERATIONS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| "VLESS mux generation registry lock poisoned".to_owned())?;
    generations.retain(|_, owner| owner.strong_count() > 0);
    if generations
        .get(&owner.generation.get())
        .and_then(Weak::upgrade)
        .is_some_and(|registered| !registered.closing.load(Ordering::Acquire))
    {
        return Err(format!(
            "VLESS mux generation {} is already active",
            owner.generation.get()
        ));
    }
    generations.insert(owner.generation.get(), Arc::downgrade(owner));
    Ok(())
}

fn unregister_vless_mux_generation(owner: &Arc<VlessMuxGenerationOwner>) {
    if let Some(generations) = VLESS_MUX_TRANSPORT_GENERATIONS.get() {
        let mut generations = cleanup_lock(generations);
        if generations
            .get(&owner.generation.get())
            .and_then(Weak::upgrade)
            .is_some_and(|registered| Arc::ptr_eq(&registered, owner))
        {
            generations.remove(&owner.generation.get());
        }
    }
}

fn vless_mux_generation(
    generation: OwnerGeneration,
) -> Result<Arc<VlessMuxGenerationOwner>, String> {
    let owner = VLESS_MUX_TRANSPORT_GENERATIONS
        .get()
        .and_then(|generations| generations.lock().ok())
        .and_then(|generations| generations.get(&generation.get()).and_then(Weak::upgrade))
        .ok_or_else(|| format!("VLESS mux generation {} is unavailable", generation.get()))?;
    if owner.closing.load(Ordering::Acquire) {
        return Err(format!(
            "VLESS mux generation {} is closing",
            generation.get()
        ));
    }
    Ok(owner)
}

fn vless_mux_pool(
    owner: &Arc<VlessMuxGenerationOwner>,
    key: VlessMuxTransportKey,
) -> Result<(Arc<VlessMuxTransportPool>, OwnerKeyPin), String> {
    let mut pools = owner
        .pools
        .lock()
        .map_err(|_| "VLESS mux owner map lock poisoned".to_owned())?;
    if owner.closing.load(Ordering::Acquire) {
        return Err("VLESS mux owner is closing".to_owned());
    }
    if !pools.contains_key(&key) && pools.len() >= owner.resources.owner_limit() {
        prune_empty_vless_mux_keys(&mut pools);
    }
    if let Some(pool) = pools.get(&key) {
        return Ok((Arc::clone(pool), pool.usage.pin()));
    }
    if pools.len() >= owner.resources.owner_limit() {
        owner
            .metrics
            .owner_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Err(format!(
            "VLESS mux owner key budget is full ({})",
            owner.resources.owner_limit()
        ));
    }
    let pool = Arc::new(VlessMuxTransportPool::new(Arc::clone(&owner.quiescent)));
    let pin = pool.usage.pin();
    pools.insert(key, Arc::clone(&pool));
    Ok((pool, pin))
}

pub async fn acquire_vless_mux_logical_stream(
    binding: ResidentProxyBinding,
    target: String,
    deadline: AbsoluteDeadline,
) -> Result<VlessMuxLogicalStream, String> {
    acquire_vless_mux_session(binding, target, deadline, None).await
}

pub async fn acquire_vless_mux_datagram_stream(
    binding: ResidentProxyBinding,
    target: std::net::SocketAddr,
    first_datagram: Bytes,
    deadline: AbsoluteDeadline,
) -> Result<VlessMuxLogicalStream, String> {
    if !binding.plan().requires_vless_xudp_owner() || first_datagram.len() > MUX_MAX_DATAGRAM_BYTES
    {
        return Err("VLESS mux owner rejected the XUDP session configuration".to_owned());
    }
    acquire_vless_mux_session(binding, target.to_string(), deadline, Some(first_datagram)).await
}

async fn acquire_vless_mux_session(
    binding: ResidentProxyBinding,
    target: String,
    deadline: AbsoluteDeadline,
    first_datagram: Option<Bytes>,
) -> Result<VlessMuxLogicalStream, String> {
    let execution = binding.execution();
    let xudp = first_datagram.is_some();
    if !xudp
        && (execution.protocol != ResidentProtocolShape::VlessMux
            || execution.wrapper != ResidentStreamWrapperPlan::Mux)
    {
        return Err("VLESS mux owner received a non-mux execution plan".to_owned());
    }
    VMessMetadata::parse(if xudp { "udp" } else { "tcp" }, &target)
        .map_err(|error| format!("build VLESS mux target metadata: {error}"))?;
    let mut key = VlessMuxTransportKey::for_binding(&binding);
    key.xudp = xudp
        && binding
            .plan()
            .vless_mux
            .and_then(|mux| mux.xudp_limit())
            .is_some();
    let owner = vless_mux_generation(key.generation)?;
    let (pool, key_pin) = vless_mux_pool(&owner, key)?;
    loop {
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "VLESS mux acquisition deadline elapsed".to_owned())?;
        let gate = time::timeout(remaining, pool.acquisition_gate.lock())
            .await
            .map_err(|_| "VLESS mux acquisition deadline elapsed".to_owned())?;
        if owner.closing.load(Ordering::Acquire) {
            return Err(format!(
                "VLESS mux generation {} is closing",
                owner.generation.get()
            ));
        }
        let selected = select_vless_mux_physical(&owner, &pool, &key_pin)?;
        if let Some((physical, permit)) = selected {
            drop(gate);
            return open_vless_mux_logical(physical, permit, target, deadline, first_datagram)
                .await;
        }
        let capacity = try_reserve_vless_mux_physical(&owner, &pool, &key_pin);
        if let Some(capacity) = capacity {
            drop(gate);
            let physical =
                build_vless_mux_physical(&owner, &pool, binding.clone(), key, deadline, capacity)
                    .await?;
            let permit = physical.reserve_logical(&owner, &key_pin).ok_or_else(|| {
                "new VLESS mux physical rejected its first logical stream".to_owned()
            })?;
            return open_vless_mux_logical(physical, permit, target, deadline, first_datagram)
                .await;
        }
        let mut notified = Box::pin(owner.changed.notified());
        notified.as_mut().enable();
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "VLESS mux capacity deadline elapsed".to_owned())?;
        drop(gate);
        owner
            .metrics
            .cumulative_capacity_waits
            .fetch_add(1, Ordering::Relaxed);
        time::timeout(remaining, notified)
            .await
            .map_err(|_| "VLESS mux capacity deadline elapsed".to_owned())?;
    }
}

fn select_vless_mux_physical(
    owner: &Arc<VlessMuxGenerationOwner>,
    pool: &Arc<VlessMuxTransportPool>,
    key_pin: &OwnerKeyPin,
) -> Result<Option<(Arc<VlessMuxPhysicalHandle>, VlessMuxLogicalPermit)>, String> {
    let mut physical = pool
        .physical
        .lock()
        .map_err(|_| "VLESS mux physical pool lock poisoned".to_owned())?;
    physical.retain(|candidate| !candidate.closed.load(Ordering::Acquire));
    loop {
        let Some(candidate) = least_loaded_vless_mux_physical(
            &physical,
            owner.resources.logical_streams_per_physical(),
        ) else {
            return Ok(None);
        };
        let candidate = Arc::clone(candidate);
        if let Some(permit) = candidate.reserve_logical(owner, key_pin) {
            return Ok(Some((candidate, permit)));
        }
    }
}

fn least_loaded_vless_mux_physical(
    physical: &[Arc<VlessMuxPhysicalHandle>],
    logical_stream_limit: usize,
) -> Option<&Arc<VlessMuxPhysicalHandle>> {
    let mut selected = None;
    let mut least_active = usize::MAX;
    for candidate in physical {
        if candidate.closed.load(Ordering::Acquire) || !candidate.accepting.load(Ordering::Acquire)
        {
            continue;
        }
        let active = candidate.active_logical.load(Ordering::Relaxed);
        if active >= logical_stream_limit.min(candidate.logical_stream_limit)
            || active >= least_active
        {
            continue;
        }
        selected = Some(candidate);
        least_active = active;
    }
    selected
}

fn try_reserve_vless_mux_physical(
    owner: &Arc<VlessMuxGenerationOwner>,
    pool: &Arc<VlessMuxTransportPool>,
    key_pin: &OwnerKeyPin,
) -> Option<VlessMuxPhysicalCapacityGuard> {
    if pool.physical_count.load(Ordering::Relaxed)
        >= owner.resources.physical_connections_per_owner()
    {
        owner
            .metrics
            .physical_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let mut current = owner.metrics.reserved_physical.load(Ordering::Relaxed);
    let reserved = loop {
        if current >= owner.resources.physical_connection_limit() {
            owner
                .metrics
                .physical_limit_rejections
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        match owner.metrics.reserved_physical.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => break current + 1,
            Err(observed) => current = observed,
        }
    };
    pool.physical_count.fetch_add(1, Ordering::Relaxed);
    update_high_water(&owner.metrics.high_water_reserved_physical, reserved);
    Some(VlessMuxPhysicalCapacityGuard {
        key_pin: key_pin.clone(),
        owner: Arc::downgrade(owner),
        pool: Arc::downgrade(pool),
    })
}

async fn open_vless_mux_logical(
    physical: Arc<VlessMuxPhysicalHandle>,
    permit: VlessMuxLogicalPermit,
    target: String,
    deadline: AbsoluteDeadline,
    first_datagram: Option<Bytes>,
) -> Result<VlessMuxLogicalStream, String> {
    let (response, receiver) = oneshot::channel();
    let command = VlessMuxPhysicalCommand::Open(VlessMuxOpenCommand {
        target,
        first_datagram,
        deadline,
        permit,
        response,
    });
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "VLESS mux logical open deadline elapsed".to_owned())?;
    match time::timeout(remaining, physical.sender.send(command)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            physical
                .metrics
                .command_queue_rejections
                .fetch_add(1, Ordering::Relaxed);
            return Err("VLESS mux physical command channel closed".to_owned());
        }
        Err(_) => {
            physical
                .metrics
                .command_queue_rejections
                .fetch_add(1, Ordering::Relaxed);
            return Err("VLESS mux logical command deadline elapsed".to_owned());
        }
    }
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "VLESS mux logical open deadline elapsed".to_owned())?;
    time::timeout(remaining, receiver)
        .await
        .map_err(|_| "VLESS mux logical open deadline elapsed".to_owned())?
        .map_err(|_| "VLESS mux physical stopped during logical open".to_owned())?
}

// Every acquirer, logical permit and build/actor capacity guard pins its entry.
// Closed handles in the physical inventory are not live actors. Checking the
// currently indexed usage under pools is the final identity/liveness check;
// snapshots and old actor callbacks never remove registry entries themselves.
fn prune_empty_vless_mux_keys(
    pools: &mut HashMap<VlessMuxTransportKey, Arc<VlessMuxTransportPool>>,
) {
    pools.retain(|_, pool| !pool.usage.is_quiescent());
}

fn prune_vless_mux_owner(owner: &Arc<VlessMuxGenerationOwner>) {
    let pools = cleanup_lock(&owner.pools)
        .values()
        .cloned()
        .collect::<Vec<_>>();
    let now = Instant::now();
    for pool in pools {
        {
            let mut physical = cleanup_lock(&pool.physical);
            physical.retain(|candidate| !candidate.closed.load(Ordering::Acquire));
            for candidate in physical.iter() {
                let idle_since = cleanup_lock(&candidate.idle_since);
                if candidate.active_logical.load(Ordering::Acquire) != 0
                    || !candidate.idle.load(Ordering::Acquire)
                {
                    continue;
                }
                let expired = pool.physical.is_poisoned()
                    || candidate.idle_since.is_poisoned()
                    || now.saturating_duration_since(*idle_since) >= owner.resources.idle_timeout();
                if expired {
                    candidate.accepting.store(false, Ordering::Release);
                    candidate.stop.store(true, Ordering::Release);
                    owner
                        .metrics
                        .cumulative_idle_expirations
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    prune_empty_vless_mux_keys(&mut cleanup_lock(&owner.pools));
}

async fn cleanup_vless_mux_owner(owner: &Arc<VlessMuxGenerationOwner>) {
    owner.closing.store(true, Ordering::Release);
    owner.changed.notify_waiters();
    let builds = cleanup_lock(&owner.builds)
        .drain()
        .map(|(_, abort)| abort)
        .collect::<Vec<_>>();
    for abort in builds {
        abort.abort();
    }
    let physical = cleanup_lock(&owner.pools)
        .values()
        .flat_map(|pool| cleanup_lock(&pool.physical).clone())
        .collect::<Vec<_>>();
    for physical in &physical {
        physical.accepting.store(false, Ordering::Release);
        physical.stop.store(true, Ordering::Release);
    }
    let cleanup = async {
        while owner.metrics.active_physical.load(Ordering::Relaxed) != 0
            || owner.metrics.active_logical.load(Ordering::Relaxed) != 0
            || owner.metrics.active_builds.load(Ordering::Relaxed) != 0
            || owner.metrics.reserved_physical.load(Ordering::Relaxed) != 0
        {
            tokio::task::yield_now().await;
        }
    };
    if time::timeout(RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, cleanup)
        .await
        .is_err()
    {
        owner
            .metrics
            .shutdown_timed_out
            .store(true, Ordering::Relaxed);
        for physical in &physical {
            if let Some(abort) = physical.abort.get() {
                abort.abort();
            }
        }
        let _ = time::timeout(RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, async {
            while owner.metrics.active_physical.load(Ordering::Relaxed) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }
    cleanup_lock(&owner.pools).clear();
}

#[cfg(test)]
mod key_tests;
#[cfg(test)]
pub(crate) mod poison_tests;

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn selection_test_physical(
        instance_id: u64,
        active_logical: usize,
        accepting: bool,
        closed: bool,
    ) -> Arc<VlessMuxPhysicalHandle> {
        let (sender, _receiver) = mpsc::channel(1);
        Arc::new(VlessMuxPhysicalHandle {
            stop: dae_resident_core::ResidentStopSignal::shared(),
            instance_id,
            sender,
            logical_stream_limit: usize::MAX,
            active_logical: AtomicUsize::new(active_logical),
            cumulative_logical: AtomicUsize::new(active_logical),
            accepting: AtomicBool::new(accepting),
            closed: AtomicBool::new(closed),
            idle: AtomicBool::new(active_logical == 0),
            idle_since: Mutex::new(Instant::now()),
            abort: OnceLock::new(),
            metrics: Arc::new(VlessMuxOwnerMetrics::default()),
        })
    }

    #[test]
    fn vless_mux_linear_selection_is_stable_and_skips_ineligible_physical() {
        let first = selection_test_physical(1, 2, true, false);
        let stable_tie = selection_test_physical(2, 1, true, false);
        let later_tie = selection_test_physical(3, 1, true, false);
        let closed = selection_test_physical(4, 0, true, true);
        let retired = selection_test_physical(5, 0, false, false);
        let saturated = selection_test_physical(6, 4, true, false);
        let physical = vec![
            Arc::clone(&first),
            Arc::clone(&stable_tie),
            later_tie,
            closed,
            retired,
            saturated,
        ];

        let selected = least_loaded_vless_mux_physical(&physical, 4).unwrap();
        assert_eq!(selected.instance_id, stable_tie.instance_id);
        assert_eq!(
            least_loaded_vless_mux_physical(&physical, 1).map(|selected| selected.instance_id),
            None
        );
    }

    #[test]
    fn vless_mux_source_keeps_tls_construction_inside_owner() {
        let owner = include_str!("vless_mux_owner.rs");
        let connection = include_str!("../../dae-resident-tcp/src/vless_handlers/connection.rs");
        let probe = include_str!("../../dae-resident-dataplane/src/probe/native_tcp/vless.rs");
        let runtime_owner = include_str!("../../dae-resident-dataplane/src/runtime_owner.rs");
        let subscription = include_str!("../../dae-resident-dataplane/src/subscription_fetch.rs");
        let control_owners =
            include_str!("../../dae-resident-dataplane/src/control_transport_owners/mod.rs");
        let requirements = include_str!(
            "../../dae-resident-dataplane/src/control_transport_owners/requirements.rs"
        );
        let model = include_str!("../../dae-resident-model/src/model.rs");
        let production = owner
            .split_once("#[cfg(test)]\nmod tests")
            .map_or(owner, |(production, _)| production);
        let build = include_str!("vless_mux_owner/build.rs");
        let session = include_str!("vless_mux_owner/session.rs");
        let constructor = "open_async_resident_tls_client_with_binding";
        assert!(build.contains("open_async_resident_tls_client_with_binding(&"));
        assert!(!production.contains(constructor));
        assert!(!session.contains(constructor));
        assert!(connection.contains("acquire_vless_mux_logical_stream"));
        assert!(probe.contains("acquire_vless_mux_logical_stream"));
        assert!(runtime_owner.contains("start_vless_mux_generation_owner"));
        assert!(requirements.contains("requires_vless_mux_owner"));
        assert!(subscription.contains("ControlTransportOwners"));
        assert!(control_owners.contains("start_vless_mux_generation_owner_on"));
        assert!(model.contains("requires_vless_mux_owner"));
        assert!(!connection.contains("resident_mux_stream_id"));
        assert!(!connection.contains("relay_tcp_over_vless_mux_tls_async"));
        assert!(!probe.contains("target.port().to_be_bytes"));
        for source in [production, build, session] {
            assert!(!source.contains("physical.sort_by_key"));
        }
    }
}
