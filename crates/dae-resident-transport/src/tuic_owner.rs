mod associations;
mod io;
mod registry;

use associations::{TuicAssociationManager, TuicAssociationRegistration, TuicQueuedUdpPacket};
use registry::run_tuic_owner_registry;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use bytes::Bytes;
use dae_outbound_quic::tuic::{
    TUIC_MAX_UDP_STREAM_FRAME_LEN, TuicAuthReport, TuicUdpPacket, TuicUdpRelayMode,
    authenticate_tuic_connection, build_tuic_dissociate_frame, build_tuic_heartbeat_frame,
    decode_tuic_udp_packet, decode_tuic_udp_stream_packet,
};
use dae_runtime_control::{
    AbsoluteDeadline, OwnerCancellationSignal, OwnerDrainReason, OwnerFailureClass,
    OwnerGeneration, PhysicalOwnerFailure, RedactedOwnerIdentity, SingleFlightBuilder,
    SingleFlightDecision, SingleFlightError, SingleFlightPhysicalOwner,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time;

use dae_resident_core::{
    RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, SharedResidentStopSignal, TuicOwnerResourceProfile,
};
use dae_resident_model::{ResidentProxyBinding, ResidentProxyProtocolPlan};

use crate::owner_metrics::update_high_water;
use crate::quic_connections::{
    ResidentConnectedQuicEndpoint, open_tuic_quic_connection_candidates_async,
};
use crate::{
    ObservedQuicEndpoint, QuicEndpointCallerClass, QuicEndpointDrainReport,
    shutdown_quic_endpoints_until, wait_quic_endpoint_idle_after_close_for,
    wait_quic_endpoint_idle_after_close_or_stop,
};

async fn wait_quic_endpoint_idle_after_close(endpoint: &ObservedQuicEndpoint) -> bool {
    wait_quic_endpoint_idle_after_close_for(endpoint, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE).await
}

/// Consecutive heartbeat datagram failures tolerated before the TUIC control
/// writer gives up and lets owner retirement tear the shared connection down.
const TUIC_HEARTBEAT_FAILURE_LIMIT: u32 = 3;
const TUIC_OWNER_IDENTITY_DOMAIN: &[u8] = b"dae/tuic-owner/v1";
const TUIC_OWNER_IDENTITY_NAMESPACE: &str = "tuic-transport";
const TUIC_UDP_STREAM_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct TuicOwnerKey {
    generation: OwnerGeneration,
    digest: [u8; 32],
}

impl std::fmt::Debug for TuicOwnerKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TuicOwnerKey")
            .field("generation", &self.generation)
            .field("digest", &"<redacted>")
            .finish()
    }
}

impl TuicOwnerKey {
    fn for_binding(binding: &ResidentProxyBinding) -> Result<Self, String> {
        let proxy = binding.plan();
        let generation = binding.runtime_generation();
        let ResidentProxyProtocolPlan::TuicQuicTcp {
            congestion,
            udp_relay_mode,
            ..
        } = &proxy.handler
        else {
            return Err(
                "TUIC owner key received a non-TUIC proxy shape; refusing to panic on the data plane"
                    .to_owned(),
            );
        };
        let mut digest = Sha256::new();
        digest.update(TUIC_OWNER_IDENTITY_DOMAIN);
        update_identity_part(&mut digest, proxy.graph_link_hash.as_bytes());
        update_identity_part(&mut digest, &binding.effective_socket_mark().to_be_bytes());
        update_identity_part(&mut digest, congestion.as_str().as_bytes());
        update_identity_part(&mut digest, udp_relay_mode.as_str().as_bytes());
        Ok(Self {
            generation,
            digest: digest.finalize().into(),
        })
    }

    fn redacted_identity(self) -> RedactedOwnerIdentity {
        RedactedOwnerIdentity::new(TUIC_OWNER_IDENTITY_NAMESPACE, self.digest)
            .expect("static TUIC owner identity namespace is valid")
    }
}

fn update_identity_part(digest: &mut Sha256, value: &[u8]) {
    digest.update((value.len() as u64).to_be_bytes());
    digest.update(value);
}

type TuicOwnerCell = SingleFlightPhysicalOwner<TuicSharedTransport>;

struct TuicOwnerIndex {
    cells: HashMap<TuicOwnerKey, Arc<TuicOwnerCell>>,
    draining: bool,
}

impl TuicOwnerIndex {
    fn new() -> Self {
        Self {
            cells: HashMap::new(),
            draining: false,
        }
    }
}

#[derive(Default)]
struct TuicOwnerRegistryMetrics {
    active_owners: AtomicUsize,
    high_water_owners: AtomicUsize,
    active_leases: AtomicUsize,
    high_water_leases: AtomicUsize,
    active_udp_associations: AtomicUsize,
    high_water_udp_associations: AtomicUsize,
    active_association_quarantine: AtomicUsize,
    high_water_association_quarantine: AtomicUsize,
    current_udp_queued_bytes: AtomicUsize,
    high_water_udp_queued_bytes: AtomicUsize,
    cumulative_builds: AtomicU64,
    cumulative_build_failures: AtomicU64,
    cumulative_reuses: AtomicU64,
    cumulative_udp_datagrams: AtomicU64,
    cumulative_udp_stream_packets: AtomicU64,
    malformed_udp_datagrams: AtomicU64,
    malformed_udp_streams: AtomicU64,
    unknown_udp_associations: AtomicU64,
    late_udp_associations: AtomicU64,
    association_limit_rejections: AtomicU64,
    association_queue_drops: AtomicU64,
    association_queue_byte_drops: AtomicU64,
    owner_limit_rejections: AtomicU64,
    command_queue_rejections: AtomicU64,
    logical_lease_rejections: AtomicU64,
    dissociate_commands: AtomicU64,
    dissociate_failures: AtomicU64,
    heartbeat_commands: AtomicU64,
    heartbeat_failures: AtomicU64,
    shutdown_timed_out: AtomicBool,
    endpoint_drain_requested: AtomicUsize,
    endpoint_drain_completed: AtomicUsize,
    endpoint_drain_timed_out: AtomicUsize,
}

impl TuicOwnerRegistryMetrics {
    fn owner_opened(&self) {
        let active = self.active_owners.fetch_add(1, Ordering::Relaxed) + 1;
        update_high_water(&self.high_water_owners, active);
    }

    fn owner_closed(&self) {
        subtract_count(&self.active_owners, 1);
    }

    fn lease_opened(&self) {
        let active = self.active_leases.fetch_add(1, Ordering::Relaxed) + 1;
        update_high_water(&self.high_water_leases, active);
    }

    fn lease_closed(&self) {
        subtract_count(&self.active_leases, 1);
    }

    fn association_opened(&self) {
        let active = self.active_udp_associations.fetch_add(1, Ordering::Relaxed) + 1;
        update_high_water(&self.high_water_udp_associations, active);
    }

    fn association_closed(&self) {
        subtract_count(&self.active_udp_associations, 1);
    }

    fn quarantine_added(&self) {
        let active = self
            .active_association_quarantine
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        update_high_water(&self.high_water_association_quarantine, active);
    }

    fn quarantine_released(&self, count: usize) {
        subtract_count(&self.active_association_quarantine, count);
    }

    fn queued_bytes_released(&self, bytes: usize) {
        subtract_count(&self.current_udp_queued_bytes, bytes);
    }

    fn begin_endpoint_drain(&self, requested: usize) {
        self.endpoint_drain_requested
            .store(requested, Ordering::Release);
        self.endpoint_drain_completed.store(0, Ordering::Release);
        self.endpoint_drain_timed_out.store(0, Ordering::Release);
    }

    fn finish_endpoint_drain(&self, report: QuicEndpointDrainReport) {
        self.endpoint_drain_requested
            .store(report.requested(), Ordering::Release);
        self.endpoint_drain_completed
            .store(report.completed(), Ordering::Release);
        self.endpoint_drain_timed_out
            .store(report.timed_out(), Ordering::Release);
        if !report.is_complete() {
            self.shutdown_timed_out.store(true, Ordering::Release);
        }
    }
}

fn subtract_count(active: &AtomicUsize, count: usize) {
    let _ = active.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_sub(count))
    });
}

struct TuicLogicalLeaseAdmission {
    limit: usize,
    active: AtomicUsize,
    metrics: Arc<TuicOwnerRegistryMetrics>,
}

impl TuicLogicalLeaseAdmission {
    fn new(limit: usize, metrics: Arc<TuicOwnerRegistryMetrics>) -> Self {
        Self {
            limit,
            active: AtomicUsize::new(0),
            metrics,
        }
    }

    fn reserve(self: &Arc<Self>) -> Result<TuicLogicalLeaseReservation, String> {
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current >= self.limit {
                self.metrics
                    .logical_lease_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "TUIC logical lease budget is full ({})",
                    self.limit
                ));
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.metrics.lease_opened();
                    return Ok(TuicLogicalLeaseReservation {
                        admission: Arc::clone(self),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

struct TuicLogicalLeaseReservation {
    admission: Arc<TuicLogicalLeaseAdmission>,
}

impl Drop for TuicLogicalLeaseReservation {
    fn drop(&mut self) {
        subtract_count(&self.admission.active, 1);
        self.admission.metrics.lease_closed();
    }
}

pub struct TuicSharedTransport {
    instance_id: u64,
    _identity: RedactedOwnerIdentity,
    remote: SocketAddr,
    endpoint: ObservedQuicEndpoint,
    connection: quinn::Connection,
    auth_report: TuicAuthReport,
    congestion: dae_outbound_quic::tuic::TuicCongestionController,
    udp_relay_mode: TuicUdpRelayMode,
    leases: Arc<TuicLogicalLeaseAdmission>,
    udp_associations: Arc<TuicAssociationManager>,
}

impl TuicSharedTransport {
    fn try_lease(self: &Arc<Self>) -> Result<TuicTransportLease, String> {
        if self.connection.close_reason().is_some() {
            return Err("TUIC shared transport is closed".to_owned());
        }
        let reservation = self.leases.reserve()?;
        Ok(TuicTransportLease {
            transport: Arc::clone(self),
            _reservation: reservation,
        })
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.connection
    }

    pub const fn remote(&self) -> SocketAddr {
        self.remote
    }

    pub fn auth_report(&self) -> &TuicAuthReport {
        &self.auth_report
    }

    pub fn congestion(&self) -> dae_outbound_quic::tuic::TuicCongestionController {
        self.congestion
    }

    pub fn udp_relay_mode(&self) -> TuicUdpRelayMode {
        self.udp_relay_mode
    }

    fn begin_close(&self) -> ObservedQuicEndpoint {
        self.udp_associations.close();
        self.connection
            .close(0_u32.into(), b"resident tuic owner draining");
        self.endpoint
            .close(0_u32.into(), b"resident tuic owner draining");
        self.endpoint.clone()
    }
}

impl Drop for TuicSharedTransport {
    fn drop(&mut self) {
        self.udp_associations.close();
        self.connection
            .close(0_u32.into(), b"resident tuic owner released");
        self.endpoint
            .close(0_u32.into(), b"resident tuic owner released");
    }
}

pub struct TuicTransportLease {
    transport: Arc<TuicSharedTransport>,
    _reservation: TuicLogicalLeaseReservation,
}

impl TuicTransportLease {
    #[cfg(any(test, feature = "test-support"))]
    pub fn instance_id(&self) -> u64 {
        self.transport.instance_id
    }

    pub fn connection(&self) -> &quinn::Connection {
        self.transport.connection()
    }

    pub fn udp_relay_mode(&self) -> TuicUdpRelayMode {
        self.transport.udp_relay_mode()
    }

    pub fn remote(&self) -> SocketAddr {
        self.transport.remote()
    }

    pub fn auth_report(&self) -> &TuicAuthReport {
        self.transport.auth_report()
    }

    pub fn congestion(&self) -> dae_outbound_quic::tuic::TuicCongestionController {
        self.transport.congestion()
    }

    pub fn open_udp_association(self) -> Result<TuicUdpAssociationLease, String> {
        let manager = Arc::clone(&self.transport.udp_associations);
        let (association_id, receiver, registration) = manager.register()?;
        Ok(TuicUdpAssociationLease {
            transport: self,
            association_id,
            receiver,
            manager,
            _registration: registration,
        })
    }
}

pub struct TuicUdpAssociationLease {
    transport: TuicTransportLease,
    association_id: u16,
    receiver: mpsc::Receiver<TuicQueuedUdpPacket>,
    manager: Arc<TuicAssociationManager>,
    _registration: TuicAssociationRegistration,
}

impl TuicUdpAssociationLease {
    pub fn association_id(&self) -> u16 {
        self.association_id
    }

    pub fn connection(&self) -> &quinn::Connection {
        self.transport.connection()
    }

    pub fn udp_relay_mode(&self) -> TuicUdpRelayMode {
        self.transport.udp_relay_mode()
    }

    pub fn try_receive(&mut self) -> Result<Option<TuicUdpPacket>, String> {
        if self.manager.is_closed() {
            return Err("TUIC UDP transport owner is closed".to_owned());
        }
        match self.receiver.try_recv() {
            Ok(packet) => Ok(Some(packet.into_packet())),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                Err("TUIC UDP transport owner is closed".to_owned())
            }
        }
    }

    pub async fn receive_until(
        &mut self,
        expiration: Option<Instant>,
    ) -> Result<Option<TuicUdpPacket>, String> {
        if self.manager.is_closed() {
            return Err("TUIC UDP transport owner is closed".to_owned());
        }
        let Some(expiration) = expiration else {
            return self
                .receiver
                .recv()
                .await
                .map(TuicQueuedUdpPacket::into_packet)
                .map(Some)
                .ok_or_else(|| "TUIC UDP transport owner is closed".to_owned());
        };
        tokio::select! {
            packet = self.receiver.recv() => packet
                .map(TuicQueuedUdpPacket::into_packet)
                .map(Some)
                .ok_or_else(|| "TUIC UDP transport owner is closed".to_owned()),
            _ = time::sleep_until(time::Instant::from_std(expiration)) => Ok(None),
        }
    }
}

struct TuicOwnedTransport {
    shared: Arc<TuicSharedTransport>,
    cell: Arc<TuicOwnerCell>,
    control_receiver: Option<mpsc::Receiver<u16>>,
}

struct TuicBuildCommand {
    key: TuicOwnerKey,
    cell: Arc<TuicOwnerCell>,
    builder: SingleFlightBuilder<TuicSharedTransport>,
    binding: ResidentProxyBinding,
    caller: QuicEndpointCallerClass,
    deadline: AbsoluteDeadline,
    response: oneshot::Sender<Result<Arc<TuicSharedTransport>, String>>,
}

enum TuicOwnerCommand {
    Build(TuicBuildCommand),
}

struct TuicBuildCompletion {
    key: TuicOwnerKey,
    owner: Option<TuicOwnedTransport>,
}

enum TuicTransportEvent {
    Closed { key: TuicOwnerKey, instance_id: u64 },
    ControlStopped { key: TuicOwnerKey, instance_id: u64 },
}

enum TuicRegistryTaskCompletion {
    Build(TuicBuildCompletion),
    Transport(TuicTransportEvent),
}

#[derive(Clone)]
pub struct TuicOwnerRegistryHandle {
    generation: OwnerGeneration,
    sender: mpsc::Sender<TuicOwnerCommand>,
    index: Arc<Mutex<TuicOwnerIndex>>,
    cancellation: OwnerCancellationSignal,
    resources: TuicOwnerResourceProfile,
    metrics: Arc<TuicOwnerRegistryMetrics>,
}

impl TuicOwnerRegistryHandle {
    pub async fn acquire(
        &self,
        binding: ResidentProxyBinding,
        caller: QuicEndpointCallerClass,
        deadline: AbsoluteDeadline,
    ) -> Result<TuicTransportLease, String> {
        let key = TuicOwnerKey::for_binding(&binding)?;
        if key.generation != self.generation {
            return Err(format!(
                "TUIC owner generation mismatch: requested={} active={}",
                key.generation.get(),
                self.generation.get()
            ));
        }
        let cell = {
            let mut index = self
                .index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if index.draining {
                return Err("TUIC owner registry is draining".to_owned());
            }
            if let Some(cell) = index.cells.get(&key) {
                Arc::clone(cell)
            } else {
                if index.cells.len() >= self.resources.owner_limit() {
                    self.metrics
                        .owner_limit_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(format!(
                        "TUIC owner budget is full ({})",
                        self.resources.owner_limit()
                    ));
                }
                let cell = Arc::new(TuicOwnerCell::new());
                index.cells.insert(key, Arc::clone(&cell));
                cell
            }
        };

        match cell
            .begin_or_observe(deadline, &self.cancellation)
            .map_err(tuic_single_flight_error)?
        {
            SingleFlightDecision::Ready(owner) => {
                self.metrics
                    .cumulative_reuses
                    .fetch_add(1, Ordering::Relaxed);
                owner.try_lease()
            }
            SingleFlightDecision::Observe(observer) => {
                let owner = observer.wait().await.map_err(tuic_single_flight_error)?;
                self.metrics
                    .cumulative_reuses
                    .fetch_add(1, Ordering::Relaxed);
                owner.try_lease()
            }
            SingleFlightDecision::Build(builder) => {
                let (response, receiver) = oneshot::channel();
                let command = TuicOwnerCommand::Build(TuicBuildCommand {
                    key,
                    cell: Arc::clone(&cell),
                    builder,
                    binding,
                    caller,
                    deadline,
                    response,
                });
                if let Err(err) = self.sender.try_send(command) {
                    self.metrics
                        .command_queue_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    let TuicOwnerCommand::Build(command) = err.into_inner();
                    command.builder.publish_failed(PhysicalOwnerFailure::new(
                        OwnerFailureClass::Resource,
                        "tuic-owner-command-queue",
                    ));
                    let _ = cell.prepare_retry();
                    return Err("TUIC owner command queue is unavailable".to_owned());
                }
                let remaining = deadline
                    .remaining_at(Instant::now())
                    .ok_or_else(|| "TUIC owner acquisition deadline elapsed".to_owned())?;
                let owner = time::timeout(remaining, receiver)
                    .await
                    .map_err(|_| "TUIC owner acquisition timeout".to_owned())?
                    .map_err(|_| "TUIC owner runtime stopped during acquisition".to_owned())??;
                owner.try_lease()
            }
        }
    }

    pub fn metrics_snapshot(&self) -> Value {
        let index = self
            .index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        json!({
            "schemaVersion": 1,
            "owner": "resident-tuic-owner-registry",
            "generation": self.generation.get(),
            "draining": index.draining,
            "registeredKeys": index.cells.len(),
            "activeOwners": self.metrics.active_owners.load(Ordering::Relaxed),
            "highWaterOwners": self.metrics.high_water_owners.load(Ordering::Relaxed),
            "activeLogicalLeases": self.metrics.active_leases.load(Ordering::Relaxed),
            "highWaterLogicalLeases": self.metrics.high_water_leases.load(Ordering::Relaxed),
            "activeUdpAssociations": self.metrics.active_udp_associations.load(Ordering::Relaxed),
            "highWaterUdpAssociations": self.metrics.high_water_udp_associations.load(Ordering::Relaxed),
            "activeAssociationQuarantine": self.metrics.active_association_quarantine.load(Ordering::Relaxed),
            "highWaterAssociationQuarantine": self.metrics.high_water_association_quarantine.load(Ordering::Relaxed),
            "currentUdpQueuedBytes": self.metrics.current_udp_queued_bytes.load(Ordering::Relaxed),
            "highWaterUdpQueuedBytes": self.metrics.high_water_udp_queued_bytes.load(Ordering::Relaxed),
            "cumulativeBuilds": self.metrics.cumulative_builds.load(Ordering::Relaxed),
            "cumulativeBuildFailures": self.metrics.cumulative_build_failures.load(Ordering::Relaxed),
            "cumulativeReuses": self.metrics.cumulative_reuses.load(Ordering::Relaxed),
            "cumulativeUdpDatagrams": self.metrics.cumulative_udp_datagrams.load(Ordering::Relaxed),
            "cumulativeUdpStreamPackets": self.metrics.cumulative_udp_stream_packets.load(Ordering::Relaxed),
            "malformedUdpDatagrams": self.metrics.malformed_udp_datagrams.load(Ordering::Relaxed),
            "malformedUdpStreams": self.metrics.malformed_udp_streams.load(Ordering::Relaxed),
            "unknownUdpAssociations": self.metrics.unknown_udp_associations.load(Ordering::Relaxed),
            "lateUdpAssociations": self.metrics.late_udp_associations.load(Ordering::Relaxed),
            "associationLimitRejections": self.metrics.association_limit_rejections.load(Ordering::Relaxed),
            "associationQueueDrops": self.metrics.association_queue_drops.load(Ordering::Relaxed),
            "associationQueueByteDrops": self.metrics.association_queue_byte_drops.load(Ordering::Relaxed),
            "ownerLimitRejections": self.metrics.owner_limit_rejections.load(Ordering::Relaxed),
            "commandQueueRejections": self.metrics.command_queue_rejections.load(Ordering::Relaxed),
            "logicalLeaseRejections": self.metrics.logical_lease_rejections.load(Ordering::Relaxed),
            "dissociateCommands": self.metrics.dissociate_commands.load(Ordering::Relaxed),
            "dissociateFailures": self.metrics.dissociate_failures.load(Ordering::Relaxed),
            "heartbeatCommands": self.metrics.heartbeat_commands.load(Ordering::Relaxed),
            "heartbeatFailures": self.metrics.heartbeat_failures.load(Ordering::Relaxed),
            "registryOwnershipReleased": self.metrics.active_owners.load(Ordering::Acquire) == 0,
            "endpointDrain": {
                "requested": self.metrics.endpoint_drain_requested.load(Ordering::Acquire),
                "completed": self.metrics.endpoint_drain_completed.load(Ordering::Acquire),
                "timedOut": self.metrics.endpoint_drain_timed_out.load(Ordering::Acquire),
            },
            "shutdownTimedOut": self.metrics.shutdown_timed_out.load(Ordering::Relaxed),
            "budget": {
                "owners": self.resources.owner_limit(),
                "commandQueueDepth": self.resources.command_queue_depth(),
                "logicalLeasesPerOwner": self.resources.logical_lease_limit(),
                "udpAssociationsPerOwner": self.resources.udp_association_limit(),
                "udpAssociationQueueDepth": self.resources.udp_association_queue_depth(),
                "udpAssociationQueueBytes": self.resources.udp_association_queue_bytes(),
                "udpOwnerQueueBytes": self.resources.udp_owner_queue_bytes(),
                "associationQuarantineLimit": self.resources.association_quarantine_limit(),
                "associationQuarantineTtlMs": self.resources.association_quarantine_ttl().as_millis(),
                "retryCooldownMs": self.resources.retry_cooldown().as_millis(),
            },
        })
    }
}

fn tuic_single_flight_error(error: SingleFlightError) -> String {
    match error {
        SingleFlightError::Cancelled(reason) => {
            format!("TUIC owner acquisition cancelled: {reason:?}")
        }
        SingleFlightError::Failed(failure) => format!(
            "TUIC owner construction failed: class={:?} operation={}",
            failure.class, failure.operation
        ),
        SingleFlightError::Draining(reason) => {
            format!("TUIC owner registry is draining: {reason:?}")
        }
        SingleFlightError::Closed => "TUIC owner registry is closed".to_owned(),
        SingleFlightError::Superseded => "TUIC owner construction was superseded".to_owned(),
        SingleFlightError::RetryUnavailable(state) => {
            format!("TUIC owner retry is unavailable from state {state:?}")
        }
    }
}

pub fn start_tuic_owner_registry(
    generation: u64,
    stop: SharedResidentStopSignal,
    stack_bytes: usize,
) -> Result<(TuicOwnerRegistryHandle, JoinHandle<()>), String> {
    start_tuic_owner_registry_with_resources(
        generation,
        stop,
        stack_bytes,
        TuicOwnerResourceProfile::selected(),
    )
}

pub fn start_tuic_owner_registry_with_resources(
    generation: u64,
    stop: SharedResidentStopSignal,
    stack_bytes: usize,
    resources: TuicOwnerResourceProfile,
) -> Result<(TuicOwnerRegistryHandle, JoinHandle<()>), String> {
    let generation = OwnerGeneration::new(generation);
    let (sender, receiver) = mpsc::channel(resources.command_queue_depth().max(1));
    let index = Arc::new(Mutex::new(TuicOwnerIndex::new()));
    let cancellation = OwnerCancellationSignal::new();
    let metrics = Arc::new(TuicOwnerRegistryMetrics::default());
    let handle = TuicOwnerRegistryHandle {
        generation,
        sender,
        index: Arc::clone(&index),
        cancellation: cancellation.clone(),
        resources,
        metrics: Arc::clone(&metrics),
    };
    let (initialized, initialization) = std::sync::mpsc::sync_channel(1);
    let thread = std::thread::Builder::new()
        .name(format!("resident-tuic-owner-{}", generation.get()))
        .stack_size(stack_bytes)
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build();
            let runtime = match runtime {
                Ok(runtime) => {
                    let _ = initialized.send(Ok(()));
                    runtime
                }
                Err(err) => {
                    let _ = initialized.send(Err(format!("build TUIC owner Tokio runtime: {err}")));
                    return;
                }
            };
            runtime.block_on(run_tuic_owner_registry(
                receiver,
                index,
                cancellation,
                resources,
                metrics,
                stop,
            ));
        })
        .map_err(|err| format!("spawn TUIC owner runtime: {err}"))?;
    initialization
        .recv()
        .map_err(|_| "TUIC owner runtime stopped during initialization".to_owned())??;
    Ok((handle, thread))
}

pub fn start_tuic_owner_registry_on(
    runtime: &tokio::runtime::Handle,
    generation: u64,
    stop: SharedResidentStopSignal,
) -> (TuicOwnerRegistryHandle, tokio::task::JoinHandle<()>) {
    let generation = OwnerGeneration::new(generation);
    let resources = TuicOwnerResourceProfile::selected();
    let (sender, receiver) = mpsc::channel(resources.command_queue_depth().max(1));
    let index = Arc::new(Mutex::new(TuicOwnerIndex::new()));
    let cancellation = OwnerCancellationSignal::new();
    let metrics = Arc::new(TuicOwnerRegistryMetrics::default());
    let handle = TuicOwnerRegistryHandle {
        generation,
        sender,
        index: Arc::clone(&index),
        cancellation: cancellation.clone(),
        resources,
        metrics: Arc::clone(&metrics),
    };
    let task = runtime.spawn(run_tuic_owner_registry(
        receiver,
        index,
        cancellation,
        resources,
        metrics,
        stop,
    ));
    (handle, task)
}

struct TuicOwnerBuildError {
    class: OwnerFailureClass,
    operation: &'static str,
    detail: String,
}

async fn build_tuic_transport(
    key: TuicOwnerKey,
    binding: ResidentProxyBinding,
    caller: QuicEndpointCallerClass,
    deadline: AbsoluteDeadline,
    metrics: Arc<TuicOwnerRegistryMetrics>,
    resources: TuicOwnerResourceProfile,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) -> Result<(TuicSharedTransport, mpsc::Receiver<u16>), TuicOwnerBuildError> {
    let proxy = binding.plan();
    let ResidentProxyProtocolPlan::TuicQuicTcp {
        uuid,
        password,
        alpn,
        allow_insecure,
        congestion,
        udp_relay_mode,
    } = &proxy.handler
    else {
        return Err(TuicOwnerBuildError {
            class: OwnerFailureClass::Transport,
            operation: "tuic-owner-shape",
            detail: "TUIC owner received a non-TUIC proxy shape".to_owned(),
        });
    };
    let connected = open_tuic_quic_connection_candidates_async(
        &binding,
        alpn,
        *allow_insecure,
        *congestion,
        *udp_relay_mode,
        deadline,
        caller,
        session_cache,
    )
    .await
    .map_err(|detail| TuicOwnerBuildError {
        class: OwnerFailureClass::Connect,
        operation: "tuic-owner-connect",
        detail,
    })?;
    let ResidentConnectedQuicEndpoint {
        remote,
        endpoint,
        connection,
    } = connected;
    let cancellation_guard = endpoint.cancellation_guard();
    let remaining = match deadline.remaining_at(Instant::now()) {
        Some(remaining) => remaining,
        None => {
            endpoint.mark_failed();
            endpoint.close(0_u32.into(), b"tuic owner auth deadline elapsed");
            wait_quic_endpoint_idle_after_close(&endpoint).await;
            return Err(TuicOwnerBuildError {
                class: OwnerFailureClass::Cancelled,
                operation: "tuic-owner-auth-deadline",
                detail: "TUIC owner authentication deadline elapsed".to_owned(),
            });
        }
    };
    let auth_report = match time::timeout(
        remaining,
        authenticate_tuic_connection(&connection, uuid, password),
    )
    .await
    {
        Ok(Ok(report)) => report,
        Ok(Err(err)) => {
            endpoint.mark_failed();
            endpoint.close(0_u32.into(), b"tuic owner auth failed");
            wait_quic_endpoint_idle_after_close(&endpoint).await;
            return Err(TuicOwnerBuildError {
                class: OwnerFailureClass::Authentication,
                operation: "tuic-owner-auth",
                detail: format!("authenticate TUIC owner: {err}"),
            });
        }
        Err(_) => {
            endpoint.mark_failed();
            endpoint.close(0_u32.into(), b"tuic owner auth timeout");
            wait_quic_endpoint_idle_after_close(&endpoint).await;
            return Err(TuicOwnerBuildError {
                class: OwnerFailureClass::Cancelled,
                operation: "tuic-owner-auth-deadline",
                detail: "TUIC owner authentication deadline elapsed".to_owned(),
            });
        }
    };
    cancellation_guard.disarm();
    endpoint.mark_ready();
    let leases = Arc::new(TuicLogicalLeaseAdmission::new(
        resources.logical_lease_limit(),
        Arc::clone(&metrics),
    ));
    let (control_sender, control_receiver) =
        mpsc::channel(resources.udp_association_limit().max(1));
    let udp_associations = Arc::new(TuicAssociationManager::new(
        resources,
        metrics,
        control_sender,
    ));
    static NEXT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);
    let instance_id = NEXT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed).max(1);
    Ok((
        TuicSharedTransport {
            instance_id,
            _identity: key.redacted_identity(),
            remote,
            endpoint,
            connection,
            auth_report,
            congestion: *congestion,
            udp_relay_mode: *udp_relay_mode,
            leases,
            udp_associations,
        },
        control_receiver,
    ))
}
