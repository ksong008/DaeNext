use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
#[cfg(any(test, feature = "test-support"))]
use std::thread::JoinHandle;
use std::time::Instant;

use bytes::Bytes;
use dae_runtime_control::{AbsoluteDeadline, OwnerGeneration};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time;

use crate::owner_cleanup::cleanup_lock;
use crate::owner_key::{OwnerKeyPin, OwnerKeyUsage};
use crate::owner_metrics::update_high_water;
use crate::transport_identity::resident_transport_binding_identity_digest;
use crate::{
    AsyncResidentTlsClient, async_resident_tls_underlay_name,
    open_async_resident_tls_client_with_binding, open_proxy_tcp_stream_with_binding,
};
use dae_resident_core::{
    H2CarrierOwnerResourceProfile, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, SharedResidentStopSignal,
};
use dae_resident_model::{
    ResidentProxyBinding, ResidentSecurityUnderlayPlan, ResidentStreamWrapperPlan,
};

mod build;
use self::build::{abort_h2_build, spawn_h2_carrier_build};
mod capacity;
use self::capacity::{try_acquire_h2_pending_open, try_reserve_h2_physical};

const H2_CARRIER_IDENTITY_DOMAIN: &[u8] = b"dae/h2-carrier-owner/v1";

enum H2CarrierIo {
    Plain(tokio::net::TcpStream),
    Tls(Box<AsyncResidentTlsClient>),
}

impl AsyncRead for H2CarrierIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for H2CarrierIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

static H2_CARRIER_GENERATIONS: OnceLock<Mutex<HashMap<u64, Weak<H2CarrierGenerationOwner>>>> =
    OnceLock::new();

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct H2CarrierKey {
    generation: OwnerGeneration,
    digest: [u8; 32],
}

impl H2CarrierKey {
    fn for_binding(binding: &ResidentProxyBinding) -> Self {
        Self {
            generation: binding.runtime_generation(),
            digest: resident_transport_binding_identity_digest(H2_CARRIER_IDENTITY_DOMAIN, binding),
        }
    }
}

impl std::fmt::Debug for H2CarrierKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("H2CarrierKey")
            .field("generation", &self.generation)
            .field("digest", &"<redacted>")
            .finish()
    }
}

#[derive(Default)]
struct H2CarrierMetrics {
    reserved_physical: AtomicUsize,
    high_water_reserved_physical: AtomicUsize,
    active_physical: AtomicUsize,
    high_water_physical: AtomicUsize,
    active_logical: AtomicUsize,
    high_water_logical: AtomicUsize,
    active_builds: AtomicUsize,
    active_pending_opens: AtomicUsize,
    high_water_pending_opens: AtomicUsize,
    cumulative_builds: AtomicU64,
    cumulative_build_failures: AtomicU64,
    cumulative_reuses: AtomicU64,
    cumulative_invalidations: AtomicU64,
    owner_limit_rejections: AtomicU64,
    physical_limit_rejections: AtomicU64,
    pending_open_limit_rejections: AtomicU64,
    shutdown_timed_out: AtomicBool,
}

impl H2CarrierMetrics {
    fn physical_opened(&self) {
        let current = self.active_physical.fetch_add(1, Ordering::Relaxed) + 1;
        update_high_water(&self.high_water_physical, current);
    }

    fn physical_closed(&self) {
        self.active_physical.fetch_sub(1, Ordering::Relaxed);
    }

    fn logical_opened(&self) {
        let current = self.active_logical.fetch_add(1, Ordering::Relaxed) + 1;
        update_high_water(&self.high_water_logical, current);
    }

    fn logical_closed(&self) {
        self.active_logical.fetch_sub(1, Ordering::Relaxed);
    }
}

struct H2CarrierManagerState {
    opening_build: Option<u64>,
    failure_revision: u64,
    last_failure: Option<String>,
    instance_id: u64,
    instance_acquisitions: u64,
    sender: Option<h2::client::SendRequest<Bytes>>,
    pending_open_admission: Option<Arc<tokio::sync::Semaphore>>,
    request_gate: Option<Arc<tokio::sync::Semaphore>>,
    tls_underlay: &'static str,
}

impl Default for H2CarrierManagerState {
    fn default() -> Self {
        Self {
            opening_build: None,
            failure_revision: 0,
            last_failure: None,
            instance_id: 0,
            instance_acquisitions: 0,
            sender: None,
            pending_open_admission: None,
            request_gate: None,
            tls_underlay: "standard-tls",
        }
    }
}

struct H2CarrierManager {
    usage: Arc<OwnerKeyUsage>,
    state: tokio::sync::Mutex<H2CarrierManagerState>,
    changed: Notify,
}

impl H2CarrierManager {
    fn new(quiescent: Arc<Notify>) -> Self {
        Self {
            usage: OwnerKeyUsage::new(quiescent),
            state: tokio::sync::Mutex::new(H2CarrierManagerState::default()),
            changed: Notify::new(),
        }
    }
}

struct H2CarrierGenerationOwner {
    generation: OwnerGeneration,
    closing: AtomicBool,
    runtime: tokio::runtime::Handle,
    runtime_worker_threads: usize,
    uses_shared_data_plane_executor: bool,
    managers: Mutex<HashMap<H2CarrierKey, Arc<H2CarrierManager>>>,
    quiescent: Arc<Notify>,
    builds: Mutex<HashMap<u64, tokio::task::AbortHandle>>,
    drivers: Mutex<HashMap<u64, tokio::task::AbortHandle>>,
    resources: H2CarrierOwnerResourceProfile,
    metrics: Arc<H2CarrierMetrics>,
    next_build_id: AtomicU64,
    next_instance_id: AtomicU64,
}

#[derive(Clone)]
pub struct H2CarrierGenerationOwnerHandle {
    owner: Arc<H2CarrierGenerationOwner>,
}

impl H2CarrierGenerationOwnerHandle {
    pub fn metrics_snapshot(&self) -> Value {
        // Poisoned locks are recovered via into_inner: the critical sections
        // below are pure state access, so a single panic must not permanently
        // wedge the carrier owner.
        let managers = self
            .owner
            .managers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let registered_keys = managers.len();
        let registered_build_tasks = self
            .owner
            .builds
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let registered_driver_tasks = self
            .owner
            .drivers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let owner_state_bytes_lower_bound = registered_keys
            .saturating_mul(
                std::mem::size_of::<H2CarrierKey>()
                    .saturating_add(std::mem::size_of::<H2CarrierManager>()),
            )
            .saturating_add(
                registered_build_tasks.saturating_mul(
                    std::mem::size_of::<u64>()
                        .saturating_add(std::mem::size_of::<tokio::task::AbortHandle>()),
                ),
            )
            .saturating_add(
                registered_driver_tasks.saturating_mul(
                    std::mem::size_of::<u64>()
                        .saturating_add(std::mem::size_of::<tokio::task::AbortHandle>()),
                ),
            );
        json!({
            "schemaVersion": 1,
            "owner": "generation-h2-carrier-owner",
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
            "registeredKeys": registered_keys,
            "registeredBuildTasks": registered_build_tasks,
            "registeredDriverTasks": registered_driver_tasks,
            "reservedPhysicalConnections": self.owner.metrics.reserved_physical.load(Ordering::Relaxed),
            "highWaterReservedPhysicalConnections": self.owner.metrics.high_water_reserved_physical.load(Ordering::Relaxed),
            "activePhysicalConnections": self.owner.metrics.active_physical.load(Ordering::Relaxed),
            "highWaterPhysicalConnections": self.owner.metrics.high_water_physical.load(Ordering::Relaxed),
            "activeLogicalStreams": self.owner.metrics.active_logical.load(Ordering::Relaxed),
            "highWaterLogicalStreams": self.owner.metrics.high_water_logical.load(Ordering::Relaxed),
            "activeBuilds": self.owner.metrics.active_builds.load(Ordering::Relaxed),
            "activePendingOpens": self.owner.metrics.active_pending_opens.load(Ordering::Relaxed),
            "highWaterPendingOpens": self.owner.metrics.high_water_pending_opens.load(Ordering::Relaxed),
            "cumulativeBuilds": self.owner.metrics.cumulative_builds.load(Ordering::Relaxed),
            "cumulativeBuildFailures": self.owner.metrics.cumulative_build_failures.load(Ordering::Relaxed),
            "cumulativeReuses": self.owner.metrics.cumulative_reuses.load(Ordering::Relaxed),
            "cumulativeInvalidations": self.owner.metrics.cumulative_invalidations.load(Ordering::Relaxed),
            "ownerLimitRejections": self.owner.metrics.owner_limit_rejections.load(Ordering::Relaxed),
            "physicalLimitRejections": self.owner.metrics.physical_limit_rejections.load(Ordering::Relaxed),
            "pendingOpenLimitRejections": self.owner.metrics.pending_open_limit_rejections.load(Ordering::Relaxed),
            "ownerStateBytesLowerBound": owner_state_bytes_lower_bound,
            "admissionEnforced": true,
            "shutdownTimedOut": self.owner.metrics.shutdown_timed_out.load(Ordering::Relaxed),
            "budget": {
                "owners": self.owner.resources.owner_limit(),
                "physicalConnections": self.owner.resources.physical_connection_limit(),
                "reusablePhysicalConnectionsPerOwner": 1,
                "drainingConnectionsCountTowardPhysicalBudget": true,
                "logicalConcurrencySource": "peer-http2-settings",
                "pendingOpensPerPhysical": self.owner.resources.pending_open_limit(),
                "pendingOpenQueueing": false,
                "streamReceiveWindowBytes": self.owner.resources.stream_receive_window_bytes(),
                "connectionReceiveWindowBytes": self.owner.resources.connection_receive_window_bytes(),
            },
        })
    }
}

pub struct H2CarrierLease {
    key_pin: OwnerKeyPin,
    sender: h2::client::SendRequest<Bytes>,
    pending_open_admission: Arc<tokio::sync::Semaphore>,
    request_gate: Arc<tokio::sync::Semaphore>,
    key: H2CarrierKey,
    instance_id: u64,
    tls_underlay: &'static str,
    owner: Weak<H2CarrierGenerationOwner>,
    metrics: Arc<H2CarrierMetrics>,
}

impl H2CarrierLease {
    pub async fn open_request(
        &self,
        request: http::Request<()>,
        end_of_stream: bool,
        deadline: AbsoluteDeadline,
        context: &str,
    ) -> Result<(H2CarrierResponseFuture, h2::SendStream<Bytes>), String> {
        let pending_open =
            try_acquire_h2_pending_open(&self.pending_open_admission, &self.metrics, context)?;
        let mut sender = self.sender.clone();
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| format!("{context} HTTP/2 stream-capacity deadline elapsed"))?;
        match time::timeout(remaining, poll_fn(|cx| sender.poll_ready(cx))).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                self.invalidate();
                return Err(format!("{context} HTTP/2 carrier is not reusable: {error}"));
            }
            Err(_) => {
                return Err(format!("{context} HTTP/2 stream-capacity deadline elapsed"));
            }
        }
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| format!("{context} HTTP/2 stream-capacity deadline elapsed"))?;
        let request_permit =
            time::timeout(remaining, Arc::clone(&self.request_gate).acquire_owned())
                .await
                .map_err(|_| format!("{context} HTTP/2 stream-capacity deadline elapsed"))?
                .map_err(|_| format!("{context} HTTP/2 request gate is closed"))?;
        let (response, send_stream) =
            sender
                .send_request(request, end_of_stream)
                .map_err(|error| {
                    self.invalidate();
                    format!("send {context} HTTP/2 request headers: {error}")
                })?;
        drop(request_permit);
        Ok((
            H2CarrierResponseFuture {
                _key_pin: self.key_pin.clone(),
                response: Box::pin(response),
                pending_open: Some(pending_open),
            },
            send_stream,
        ))
    }

    pub fn tls_underlay(&self) -> &'static str {
        self.tls_underlay
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn physical_instance_id(&self) -> u64 {
        self.instance_id
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn current_max_send_streams(&self) -> usize {
        self.sender.current_max_send_streams()
    }

    pub fn invalidate(&self) {
        let Some(owner) = self.owner.upgrade() else {
            return;
        };
        let key = self.key;
        let instance_id = self.instance_id;
        let runtime = owner.runtime.clone();
        let key_pin = self.key_pin.clone();
        runtime.spawn(async move {
            let _key_pin = key_pin;
            invalidate_h2_carrier(&owner, key, instance_id).await;
        });
    }
}

struct H2PendingOpenPermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
    metrics: Arc<H2CarrierMetrics>,
}

pub struct H2CarrierResponseFuture {
    _key_pin: OwnerKeyPin,
    response: Pin<Box<h2::client::ResponseFuture>>,
    pending_open: Option<H2PendingOpenPermit>,
}

struct H2PhysicalPermit {
    metrics: Arc<H2CarrierMetrics>,
}

struct H2BuildMetricGuard {
    key_pin: OwnerKeyPin,
    owner: Arc<H2CarrierGenerationOwner>,
    build_id: u64,
}

struct H2PhysicalMetricGuard {
    metrics: Arc<H2CarrierMetrics>,
}

struct H2DriverInventoryGuard {
    _key_pin: OwnerKeyPin,
    owner: Arc<H2CarrierGenerationOwner>,
    instance_id: u64,
}

#[cfg(any(test, feature = "test-support"))]
pub fn start_h2_carrier_generation_owner(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
) -> Result<(H2CarrierGenerationOwnerHandle, JoinHandle<()>), String> {
    let runtime_worker_threads = runtime_worker_threads.max(1);
    let runtime = if runtime_worker_threads == 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(runtime_worker_threads)
            .thread_name("resident-h2-carrier-runtime")
            .thread_stack_size(thread_stack_bytes)
            .enable_io()
            .enable_time()
            .build()
    }
    .map_err(|error| format!("build HTTP/2 carrier owner runtime: {error}"))?;
    let owner = Arc::new(H2CarrierGenerationOwner {
        generation: OwnerGeneration::new(generation),
        closing: AtomicBool::new(false),
        runtime: runtime.handle().clone(),
        runtime_worker_threads,
        uses_shared_data_plane_executor: false,
        managers: Mutex::new(HashMap::new()),
        quiescent: Arc::new(Notify::new()),
        builds: Mutex::new(HashMap::new()),
        drivers: Mutex::new(HashMap::new()),
        resources: H2CarrierOwnerResourceProfile::selected(),
        metrics: Arc::new(H2CarrierMetrics::default()),
        next_build_id: AtomicU64::new(1),
        next_instance_id: AtomicU64::new(1),
    });
    register_h2_carrier_generation(&owner)?;
    let thread_owner = Arc::clone(&owner);
    let thread = std::thread::Builder::new()
        .name(format!("resident-h2-carrier-owner-{generation}"))
        .stack_size(thread_stack_bytes)
        .spawn(move || {
            runtime.block_on(async move {
                maintain_h2_keys(&thread_owner, &stop).await;
                thread_owner.closing.store(true, Ordering::Release);
                unregister_h2_carrier_generation(&thread_owner);
                cleanup_h2_carrier_owner(&thread_owner).await;
            });
        })
        .map_err(|error| {
            unregister_h2_carrier_generation(&owner);
            format!("spawn HTTP/2 carrier owner runtime: {error}")
        })?;
    Ok((H2CarrierGenerationOwnerHandle { owner }, thread))
}

pub fn start_h2_carrier_generation_owner_on(
    runtime: &tokio::runtime::Handle,
    generation: u64,
    stop: SharedResidentStopSignal,
    runtime_worker_threads: usize,
) -> Result<(H2CarrierGenerationOwnerHandle, tokio::task::JoinHandle<()>), String> {
    let owner = Arc::new(H2CarrierGenerationOwner {
        generation: OwnerGeneration::new(generation),
        closing: AtomicBool::new(false),
        runtime: runtime.clone(),
        runtime_worker_threads: runtime_worker_threads.max(1),
        uses_shared_data_plane_executor: true,
        managers: Mutex::new(HashMap::new()),
        quiescent: Arc::new(Notify::new()),
        builds: Mutex::new(HashMap::new()),
        drivers: Mutex::new(HashMap::new()),
        resources: H2CarrierOwnerResourceProfile::selected(),
        metrics: Arc::new(H2CarrierMetrics::default()),
        next_build_id: AtomicU64::new(1),
        next_instance_id: AtomicU64::new(1),
    });
    register_h2_carrier_generation(&owner)?;
    let task_owner = Arc::clone(&owner);
    let task = runtime.spawn(async move {
        maintain_h2_keys(&task_owner, &stop).await;
        task_owner.closing.store(true, Ordering::Release);
        unregister_h2_carrier_generation(&task_owner);
        cleanup_h2_carrier_owner(&task_owner).await;
    });
    Ok((H2CarrierGenerationOwnerHandle { owner }, task))
}

fn register_h2_carrier_generation(owner: &Arc<H2CarrierGenerationOwner>) -> Result<(), String> {
    let mut generations = H2_CARRIER_GENERATIONS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| "HTTP/2 carrier generation registry lock poisoned".to_owned())?;
    generations.retain(|_, owner| owner.strong_count() > 0);
    if generations
        .get(&owner.generation.get())
        .and_then(Weak::upgrade)
        .is_some_and(|registered| !registered.closing.load(Ordering::Acquire))
    {
        return Err(format!(
            "HTTP/2 carrier generation {} is already active",
            owner.generation.get()
        ));
    }
    generations.insert(owner.generation.get(), Arc::downgrade(owner));
    Ok(())
}

fn unregister_h2_carrier_generation(owner: &Arc<H2CarrierGenerationOwner>) {
    if let Some(generations) = H2_CARRIER_GENERATIONS.get() {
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

fn h2_carrier_generation(
    generation: OwnerGeneration,
) -> Result<Arc<H2CarrierGenerationOwner>, String> {
    let owner = H2_CARRIER_GENERATIONS
        .get()
        .and_then(|generations| generations.lock().ok())
        .and_then(|generations| generations.get(&generation.get()).and_then(Weak::upgrade))
        .ok_or_else(|| {
            format!(
                "HTTP/2 carrier generation {} is unavailable",
                generation.get()
            )
        })?;
    if owner.closing.load(Ordering::Acquire) {
        return Err(format!(
            "HTTP/2 carrier generation {} is closing",
            generation.get()
        ));
    }
    Ok(owner)
}

// The only registry mutation lock is managers. Pins cover state-lock waits,
// builds, real drivers (including drain), leases and invalidation callbacks.
// Pruning never takes an async state/inventory lock or operates on a snapshot.
fn prune_h2_keys(managers: &mut HashMap<H2CarrierKey, Arc<H2CarrierManager>>) {
    managers.retain(|_, manager| !manager.usage.is_quiescent());
}

async fn maintain_h2_keys(owner: &H2CarrierGenerationOwner, stop: &SharedResidentStopSignal) {
    let mut listener = stop.listener();
    loop {
        tokio::select! {
            _ = listener.cancelled() => return,
            _ = owner.quiescent.notified() => prune_h2_keys(&mut cleanup_lock(&owner.managers)),
        }
    }
}

fn h2_carrier_manager(
    owner: &H2CarrierGenerationOwner,
    key: H2CarrierKey,
) -> Result<(Arc<H2CarrierManager>, OwnerKeyPin), String> {
    let mut managers = owner
        .managers
        .lock()
        .map_err(|_| "HTTP/2 carrier owner map lock poisoned".to_owned())?;
    if owner.closing.load(Ordering::Acquire) {
        return Err("HTTP/2 carrier owner is closing".to_owned());
    }
    if !managers.contains_key(&key) && managers.len() >= owner.resources.owner_limit() {
        prune_h2_keys(&mut managers);
    }
    if let Some(manager) = managers.get(&key) {
        return Ok((Arc::clone(manager), manager.usage.pin()));
    }
    if managers.len() >= owner.resources.owner_limit() {
        owner
            .metrics
            .owner_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Err(format!(
            "HTTP/2 carrier owner budget is full ({})",
            owner.resources.owner_limit()
        ));
    }
    let manager = Arc::new(H2CarrierManager::new(Arc::clone(&owner.quiescent)));
    let pin = manager.usage.pin();
    managers.insert(key, Arc::clone(&manager));
    Ok((manager, pin))
}

pub async fn acquire_h2_carrier(
    binding: ResidentProxyBinding,
    deadline: AbsoluteDeadline,
) -> Result<H2CarrierLease, String> {
    let key = H2CarrierKey::for_binding(&binding);
    let owner = h2_carrier_generation(key.generation)?;
    let (manager, key_pin) = h2_carrier_manager(&owner, key)?;
    let initial_failure_revision = manager.state.lock().await.failure_revision;
    loop {
        if owner.closing.load(Ordering::Acquire) {
            return Err(format!(
                "HTTP/2 carrier generation {} is closing",
                owner.generation.get()
            ));
        }
        let notified = manager.changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        {
            let mut state = manager.state.lock().await;
            if let (Some(sender), Some(pending_open_admission), Some(request_gate)) = (
                state.sender.clone(),
                state.pending_open_admission.clone(),
                state.request_gate.clone(),
            ) {
                owner.metrics.logical_opened();
                if state.instance_acquisitions != 0 {
                    owner
                        .metrics
                        .cumulative_reuses
                        .fetch_add(1, Ordering::Relaxed);
                }
                state.instance_acquisitions = state.instance_acquisitions.saturating_add(1);
                return Ok(H2CarrierLease {
                    key_pin,
                    sender,
                    pending_open_admission,
                    request_gate,
                    key,
                    instance_id: state.instance_id,
                    tls_underlay: state.tls_underlay,
                    owner: Arc::downgrade(&owner),
                    metrics: Arc::clone(&owner.metrics),
                });
            }
            if state.failure_revision != initial_failure_revision {
                return Err(state
                    .last_failure
                    .clone()
                    .unwrap_or_else(|| "HTTP/2 carrier build failed".to_owned()));
            }
            if state.opening_build.is_none() {
                let physical = try_reserve_h2_physical(&owner)?;
                let (build_id, start) = spawn_h2_carrier_build(
                    &owner,
                    &manager,
                    binding.clone(),
                    deadline,
                    physical,
                    key_pin.clone(),
                )?;
                state.opening_build = Some(build_id);
                if start.send(()).is_err() {
                    state.opening_build = None;
                    abort_h2_build(&owner, build_id);
                    return Err("HTTP/2 carrier build stopped before startup".to_owned());
                }
            }
        }
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "HTTP/2 carrier acquisition deadline elapsed".to_owned())?;
        time::timeout(remaining, notified.as_mut())
            .await
            .map_err(|_| "HTTP/2 carrier acquisition deadline elapsed".to_owned())?;
    }
}

async fn invalidate_h2_carrier(
    owner: &Arc<H2CarrierGenerationOwner>,
    key: H2CarrierKey,
    instance_id: u64,
) {
    let manager = cleanup_lock(&owner.managers).get(&key).cloned();
    let Some(manager) = manager else {
        return;
    };
    let mut state = manager.state.lock().await;
    if state.instance_id == instance_id && state.sender.take().is_some() {
        state.pending_open_admission = None;
        state.request_gate = None;
        state.instance_acquisitions = 0;
        owner
            .metrics
            .cumulative_invalidations
            .fetch_add(1, Ordering::Relaxed);
    }
    drop(state);
    manager.changed.notify_waiters();
}

async fn cleanup_h2_carrier_owner(owner: &Arc<H2CarrierGenerationOwner>) {
    owner.closing.store(true, Ordering::Release);
    let managers = cleanup_lock(&owner.managers)
        .drain()
        .map(|(_, manager)| manager)
        .collect::<Vec<_>>();
    let cleanup = async {
        let build_aborts = cleanup_lock(&owner.builds)
            .drain()
            .map(|(_, abort)| abort)
            .collect::<Vec<_>>();
        for abort in build_aborts {
            abort.abort();
        }
        let driver_aborts = cleanup_lock(&owner.drivers)
            .drain()
            .map(|(_, abort)| abort)
            .collect::<Vec<_>>();
        for abort in driver_aborts {
            abort.abort();
        }
        for manager in managers {
            let mut state = manager.state.lock().await;
            state.sender = None;
            state.pending_open_admission = None;
            state.request_gate = None;
            state.instance_acquisitions = 0;
            state.opening_build = None;
            drop(state);
            manager.changed.notify_waiters();
        }
        while owner.metrics.active_physical.load(Ordering::Relaxed) != 0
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
    }
}

#[cfg(test)]
#[path = "../tests/unit/h2_carrier_owner/key_tests.rs"]
mod key_tests;
#[cfg(test)]
#[path = "../tests/unit/h2_carrier_owner/poison_tests.rs"]
mod poison_tests;

#[cfg(test)]
#[path = "../tests/unit/h2_carrier_owner/tests.rs"]
mod tests;
