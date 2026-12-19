mod metrics;
mod registry;
mod udp_sessions;

use registry::run_hysteria2_owner_registry;
use udp_sessions::{
    Hysteria2QueuedUdpMessage, Hysteria2UdpSessionManager, Hysteria2UdpSessionRegistration,
};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use dae_outbound_quic::hysteria2::{
    Hysteria2AuthReport, Hysteria2AuthenticatedSession, Hysteria2BbrProfile,
    Hysteria2CongestionNegotiation, Hysteria2CongestionRuntime,
    Hysteria2EffectiveCongestionController, Hysteria2ServerBandwidthResponse, Hysteria2UdpMessage,
    authenticate_hysteria2_connection, decode_hysteria2_udp_message,
    hysteria2_padding_metrics_snapshot,
};
use dae_runtime_control::{
    AbsoluteDeadline, OwnerCancellationSignal, OwnerDrainReason, OwnerFailureClass,
    OwnerGeneration, PhysicalOwnerFailure, PhysicalOwnerState, RedactedOwnerIdentity,
    SingleFlightBuilder, SingleFlightDecision, SingleFlightError, SingleFlightPhysicalOwner,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time;

use dae_resident_core::{
    Hysteria2OwnerResourceProfile, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE,
    ResidentUdpPayloadAdmission, ResidentUdpPayloadPermit, SharedResidentStopSignal,
};
#[cfg(test)]
use dae_resident_core::{
    RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT, ResidentRuntimeProfile, ResidentStopSignal,
};
use dae_resident_model::{ResidentProxyBinding, ResidentProxyProtocolPlan};

use crate::hysteria2_failure::{Hysteria2Failure, Hysteria2FailureClass};
use crate::hysteria2_port_hopping::Hysteria2PortHoppingMetrics;
use crate::owner_metrics::update_high_water;
use crate::quic_connections::{
    Hysteria2QuicConnectionRequest, ResidentConnectedQuicEndpoint,
    open_hysteria2_quic_connection_candidates_async,
};
use crate::{
    ObservedQuicEndpoint, QuicEndpointCallerClass, QuicEndpointDrainReport,
    shutdown_quic_endpoints_until, wait_quic_endpoint_idle_after_close_for,
    wait_quic_endpoint_idle_after_close_or_stop,
};

async fn wait_quic_endpoint_idle_after_close(endpoint: &ObservedQuicEndpoint) -> bool {
    wait_quic_endpoint_idle_after_close_for(endpoint, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE).await
}

const HYSTERIA2_OWNER_IDENTITY_DOMAIN: &[u8] = b"dae/hysteria2-owner/v2";
const HYSTERIA2_OWNER_IDENTITY_NAMESPACE: &str = "hysteria2-transport";

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Hysteria2OwnerKey {
    generation: OwnerGeneration,
    digest: [u8; 32],
    datagram_only: bool,
}

impl std::fmt::Debug for Hysteria2OwnerKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Hysteria2OwnerKey")
            .field("generation", &self.generation)
            .field("digest", &"<redacted>")
            .finish()
    }
}

impl Hysteria2OwnerKey {
    fn for_binding(binding: &ResidentProxyBinding) -> Self {
        let proxy = binding.plan();
        let generation = binding.runtime_generation();
        let mut digest = Sha256::new();
        digest.update(HYSTERIA2_OWNER_IDENTITY_DOMAIN);
        update_identity_part(&mut digest, proxy.server_host.as_bytes());
        update_identity_part(&mut digest, &proxy.server_port.to_be_bytes());
        let ResidentProxyProtocolPlan::Hysteria2QuicTcp {
            auth,
            tls_identity,
            max_tx,
            max_rx,
            congestion,
            obfs,
            port_hop_ports,
            port_hop_interval,
        } = &proxy.handler
        else {
            update_identity_part(&mut digest, proxy.graph_link_hash.as_bytes());
            update_identity_part(&mut digest, &binding.effective_socket_mark().to_be_bytes());
            return Self {
                generation,
                digest: digest.finalize().into(),
                datagram_only: false,
            };
        };
        update_identity_part(&mut digest, auth.as_bytes());
        update_identity_part(&mut digest, &tls_identity.effective_identity_sha256());
        update_identity_part(&mut digest, &max_tx.to_be_bytes());
        update_identity_part(&mut digest, &max_rx.to_be_bytes());
        update_identity_part(&mut digest, congestion.controller.as_str().as_bytes());
        update_identity_part(&mut digest, congestion.bbr_profile.as_str().as_bytes());
        update_identity_part(
            &mut digest,
            &[u8::from(congestion.disable_loss_compensation)],
        );
        update_identity_part(&mut digest, obfs.mode.as_bytes());
        update_identity_part(&mut digest, obfs.password.as_bytes());
        for port in port_hop_ports {
            update_identity_part(&mut digest, &port.to_be_bytes());
        }
        update_identity_part(&mut digest, &port_hop_interval.as_nanos().to_be_bytes());
        update_identity_part(&mut digest, &binding.effective_socket_mark().to_be_bytes());
        Self {
            generation,
            digest: digest.finalize().into(),
            datagram_only: false,
        }
    }

    fn redacted_identity(self) -> RedactedOwnerIdentity {
        let digest = if self.datagram_only {
            let mut digest = Sha256::new();
            digest.update(b"dae/hysteria2-datagram-owner/v1");
            digest.update(self.digest);
            digest.finalize().into()
        } else {
            self.digest
        };
        RedactedOwnerIdentity::new(HYSTERIA2_OWNER_IDENTITY_NAMESPACE, digest)
            .expect("static Hysteria2 owner identity namespace is valid")
    }

    #[cfg(test)]
    fn fixture(generation: u64, identity: &[u8]) -> Self {
        let mut digest = Sha256::new();
        digest.update(HYSTERIA2_OWNER_IDENTITY_DOMAIN);
        update_identity_part(&mut digest, identity);
        Self {
            generation: OwnerGeneration::new(generation),
            digest: digest.finalize().into(),
            datagram_only: false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn hysteria2_owner_identity_digest_for_test(binding: &ResidentProxyBinding) -> [u8; 32] {
    Hysteria2OwnerKey::for_binding(binding).digest
}

fn update_identity_part(digest: &mut Sha256, value: &[u8]) {
    digest.update((value.len() as u64).to_be_bytes());
    digest.update(value);
}

type Hysteria2OwnerCell = SingleFlightPhysicalOwner<Hysteria2SharedTransport>;

struct Hysteria2OwnerIndex {
    cells: HashMap<Hysteria2OwnerKey, Arc<Hysteria2OwnerCell>>,
    draining: bool,
}

impl Hysteria2OwnerIndex {
    fn new() -> Self {
        Self {
            cells: HashMap::new(),
            draining: false,
        }
    }

    fn binding_count(&self) -> usize {
        self.cells
            .keys()
            .filter(|key| {
                !key.datagram_only
                    || !self.cells.contains_key(&Hysteria2OwnerKey {
                        datagram_only: false,
                        ..**key
                    })
            })
            .count()
    }

    fn admits_new_cell(&self, key: Hysteria2OwnerKey, binding_limit: usize) -> bool {
        self.cells.len() < binding_limit
            || self.cells.contains_key(&Hysteria2OwnerKey {
                datagram_only: !key.datagram_only,
                ..key
            })
            || self.binding_count() < binding_limit
    }
}

#[derive(Default)]
struct Hysteria2OwnerRegistryMetrics {
    port_hopping: Arc<Hysteria2PortHoppingMetrics>,
    active_owners: AtomicUsize,
    high_water_owners: AtomicUsize,
    active_leases: AtomicUsize,
    high_water_leases: AtomicUsize,
    cumulative_builds: AtomicU64,
    cumulative_build_failures: AtomicU64,
    failure_cleanup_timeouts: AtomicU64,
    failed_cell_evictions: AtomicU64,
    failed_cell_removal_misses: AtomicU64,
    cumulative_reuses: AtomicU64,
    owner_limit_rejections: AtomicU64,
    command_queue_rejections: AtomicU64,
    logical_lease_rejections: AtomicU64,
    active_udp_sessions: AtomicUsize,
    high_water_udp_sessions: AtomicUsize,
    cumulative_udp_datagrams: AtomicU64,
    malformed_udp_datagrams: AtomicU64,
    unknown_udp_sessions: AtomicU64,
    late_udp_sessions: AtomicU64,
    udp_session_queue_drops: AtomicU64,
    udp_session_queue_byte_drops: AtomicU64,
    udp_session_rejections: AtomicU64,
    current_udp_queued_bytes: AtomicUsize,
    high_water_udp_queued_bytes: AtomicUsize,
    active_udp_session_quarantine: AtomicUsize,
    high_water_udp_session_quarantine: AtomicUsize,
    next_transport_instance: AtomicU64,
    shutdown_timed_out: AtomicBool,
    endpoint_drain_requested: AtomicUsize,
    endpoint_drain_completed: AtomicUsize,
    endpoint_drain_idle_completed: AtomicUsize,
    endpoint_drain_forced_released: AtomicUsize,
    endpoint_drain_timed_out: AtomicUsize,
    active_brutal_controllers: AtomicUsize,
    active_bbr_controllers: AtomicUsize,
    active_reno_controllers: AtomicUsize,
    high_water_brutal_controllers: AtomicUsize,
    high_water_bbr_controllers: AtomicUsize,
    high_water_reno_controllers: AtomicUsize,
    cumulative_bandwidth_auto: AtomicU64,
    cumulative_bandwidth_zero: AtomicU64,
    cumulative_bandwidth_known: AtomicU64,
    last_max_tx: AtomicU64,
    last_max_rx: AtomicU64,
    last_server_rx: AtomicU64,
    last_effective_tx: AtomicU64,
    last_controller: AtomicU8,
    last_bbr_profile: AtomicU8,
    last_loss_compensation: AtomicBool,
}

impl Hysteria2OwnerRegistryMetrics {
    fn owner_opened(&self) {
        let active = self.active_owners.fetch_add(1, Ordering::AcqRel) + 1;
        update_high_water(&self.high_water_owners, active);
    }

    fn owner_closed(&self) {
        subtract_count(&self.active_owners, 1);
    }

    fn lease_opened(&self) {
        let active = self.active_leases.fetch_add(1, Ordering::AcqRel) + 1;
        update_high_water(&self.high_water_leases, active);
    }

    fn lease_closed(&self) {
        subtract_count(&self.active_leases, 1);
    }

    fn udp_session_opened(&self) {
        let active = self.active_udp_sessions.fetch_add(1, Ordering::AcqRel) + 1;
        update_high_water(&self.high_water_udp_sessions, active);
    }

    fn udp_session_closed(&self) {
        subtract_count(&self.active_udp_sessions, 1);
    }

    fn next_transport_instance(&self) -> u64 {
        let instance = self.next_transport_instance.fetch_add(1, Ordering::Relaxed);
        instance.wrapping_add(1).max(1)
    }

    fn udp_payload_queued(&self, bytes: usize) {
        let current = self
            .current_udp_queued_bytes
            .fetch_add(bytes, Ordering::AcqRel)
            + bytes;
        update_high_water(&self.high_water_udp_queued_bytes, current);
    }

    fn udp_payload_released(&self, bytes: usize) {
        subtract_count(&self.current_udp_queued_bytes, bytes);
    }

    fn udp_session_quarantined(&self) {
        let active = self
            .active_udp_session_quarantine
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        update_high_water(&self.high_water_udp_session_quarantine, active);
    }

    fn udp_session_quarantine_released(&self, count: usize) {
        subtract_count(&self.active_udp_session_quarantine, count);
    }

    fn begin_endpoint_drain(&self, requested: usize) {
        self.endpoint_drain_requested
            .store(requested, Ordering::Release);
        self.endpoint_drain_completed.store(0, Ordering::Release);
        self.endpoint_drain_idle_completed
            .store(0, Ordering::Release);
        self.endpoint_drain_forced_released
            .store(0, Ordering::Release);
        self.endpoint_drain_timed_out.store(0, Ordering::Release);
    }

    fn finish_endpoint_drain(&self, report: QuicEndpointDrainReport) {
        self.endpoint_drain_requested
            .store(report.requested(), Ordering::Release);
        self.endpoint_drain_completed
            .store(report.completed(), Ordering::Release);
        self.endpoint_drain_idle_completed
            .store(report.idle_completed(), Ordering::Release);
        self.endpoint_drain_forced_released
            .store(report.forced_released(), Ordering::Release);
        self.endpoint_drain_timed_out
            .store(report.timed_out(), Ordering::Release);
        if !report.is_complete() {
            self.shutdown_timed_out.store(true, Ordering::Release);
        }
    }

    fn congestion_negotiated(
        self: &Arc<Self>,
        negotiation: Hysteria2CongestionNegotiation,
    ) -> Hysteria2CongestionObservation {
        let (active, high_water, controller_code) = match negotiation.controller {
            Hysteria2EffectiveCongestionController::Brutal => (
                &self.active_brutal_controllers,
                &self.high_water_brutal_controllers,
                1,
            ),
            Hysteria2EffectiveCongestionController::Bbr => (
                &self.active_bbr_controllers,
                &self.high_water_bbr_controllers,
                2,
            ),
            Hysteria2EffectiveCongestionController::Reno => (
                &self.active_reno_controllers,
                &self.high_water_reno_controllers,
                3,
            ),
        };
        let current = active.fetch_add(1, Ordering::AcqRel) + 1;
        update_high_water(high_water, current);
        match negotiation.server_response {
            Hysteria2ServerBandwidthResponse::Auto => {
                self.cumulative_bandwidth_auto
                    .fetch_add(1, Ordering::Relaxed);
            }
            Hysteria2ServerBandwidthResponse::Unlimited => {
                self.cumulative_bandwidth_zero
                    .fetch_add(1, Ordering::Relaxed);
            }
            Hysteria2ServerBandwidthResponse::Known => {
                self.cumulative_bandwidth_known
                    .fetch_add(1, Ordering::Relaxed);
            }
            Hysteria2ServerBandwidthResponse::Pending => {}
        }
        self.last_max_tx
            .store(negotiation.max_tx, Ordering::Relaxed);
        self.last_max_rx
            .store(negotiation.max_rx, Ordering::Relaxed);
        self.last_server_rx
            .store(negotiation.server_rx, Ordering::Relaxed);
        self.last_effective_tx
            .store(negotiation.effective_tx, Ordering::Relaxed);
        self.last_controller
            .store(controller_code, Ordering::Relaxed);
        self.last_bbr_profile.store(
            match negotiation.profile {
                Hysteria2BbrProfile::Standard => 1,
                Hysteria2BbrProfile::Conservative => 2,
                Hysteria2BbrProfile::Aggressive => 3,
            },
            Ordering::Relaxed,
        );
        self.last_loss_compensation
            .store(negotiation.loss_compensation, Ordering::Relaxed);
        Hysteria2CongestionObservation {
            metrics: Arc::clone(self),
            controller: negotiation.controller,
        }
    }
}

struct Hysteria2CongestionObservation {
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    controller: Hysteria2EffectiveCongestionController,
}

impl Drop for Hysteria2CongestionObservation {
    fn drop(&mut self) {
        let active = match self.controller {
            Hysteria2EffectiveCongestionController::Brutal => {
                &self.metrics.active_brutal_controllers
            }
            Hysteria2EffectiveCongestionController::Bbr => &self.metrics.active_bbr_controllers,
            Hysteria2EffectiveCongestionController::Reno => &self.metrics.active_reno_controllers,
        };
        subtract_count(active, 1);
    }
}

fn subtract_count(active: &AtomicUsize, count: usize) {
    let _ = active.try_update(Ordering::AcqRel, Ordering::Relaxed, |value| {
        Some(value.saturating_sub(count))
    });
}

struct Hysteria2LogicalLeaseAdmission {
    limit: Option<usize>,
    active: AtomicUsize,
    high_water: AtomicUsize,
    registry_metrics: Arc<Hysteria2OwnerRegistryMetrics>,
}

impl Hysteria2LogicalLeaseAdmission {
    fn new(
        limit: Option<usize>,
        registry_metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    ) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.map(|value| value.max(1)),
            active: AtomicUsize::new(0),
            high_water: AtomicUsize::new(0),
            registry_metrics,
        })
    }

    fn reserve(self: &Arc<Self>) -> Result<Hysteria2LogicalLeaseReservation, String> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if self.limit.is_some_and(|limit| active >= limit) {
                self.registry_metrics
                    .logical_lease_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "Hysteria2 logical lease budget is full ({})",
                    self.limit.expect("fixed logical lease limit is present")
                ));
            }
            let Some(next_active) = active.checked_add(1) else {
                self.registry_metrics
                    .logical_lease_rejections
                    .fetch_add(1, Ordering::Relaxed);
                return Err("Hysteria2 logical lease counter is exhausted".to_owned());
            };
            match self.active.compare_exchange_weak(
                active,
                next_active,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => active = observed,
            }
        }
        update_high_water(&self.high_water, active.saturating_add(1));
        self.registry_metrics.lease_opened();
        Ok(Hysteria2LogicalLeaseReservation {
            admission: Some(Arc::clone(self)),
        })
    }
}

struct Hysteria2LogicalLeaseReservation {
    admission: Option<Arc<Hysteria2LogicalLeaseAdmission>>,
}

impl Drop for Hysteria2LogicalLeaseReservation {
    fn drop(&mut self) {
        if let Some(admission) = self.admission.take() {
            subtract_count(&admission.active, 1);
            admission.registry_metrics.lease_closed();
        }
    }
}

pub struct Hysteria2SharedTransport {
    instance_id: u64,
    _identity: RedactedOwnerIdentity,
    remote: SocketAddr,
    endpoint: ObservedQuicEndpoint,
    connection: quinn::Connection,
    auth_report: Hysteria2AuthReport,
    _congestion_observation: Hysteria2CongestionObservation,
    leases: Arc<Hysteria2LogicalLeaseAdmission>,
    udp_sessions: Arc<Hysteria2UdpSessionManager>,
}

impl Hysteria2SharedTransport {
    fn try_lease(self: &Arc<Self>) -> Result<Hysteria2TransportLease, String> {
        if self.connection.close_reason().is_some() {
            return Err("Hysteria2 shared transport is closed".to_owned());
        }
        let reservation = self.leases.reserve()?;
        Ok(Hysteria2TransportLease {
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

    pub fn auth_report(&self) -> &Hysteria2AuthReport {
        &self.auth_report
    }

    fn begin_close(&self) -> ObservedQuicEndpoint {
        self.udp_sessions.close();
        self.connection
            .close(0_u32.into(), b"resident hysteria2 owner draining");
        self.endpoint
            .close(0_u32.into(), b"resident hysteria2 owner draining");
        self.endpoint.clone()
    }
}

impl Drop for Hysteria2SharedTransport {
    fn drop(&mut self) {
        self.udp_sessions.close();
        self.connection
            .close(0_u32.into(), b"resident hysteria2 owner released");
        self.endpoint
            .close(0_u32.into(), b"resident hysteria2 owner released");
    }
}

pub struct Hysteria2TransportLease {
    transport: Arc<Hysteria2SharedTransport>,
    _reservation: Hysteria2LogicalLeaseReservation,
}

impl Hysteria2TransportLease {
    pub fn connection(&self) -> &quinn::Connection {
        self.transport.connection()
    }

    pub fn remote(&self) -> SocketAddr {
        self.transport.remote()
    }

    pub fn auth_report(&self) -> &Hysteria2AuthReport {
        self.transport.auth_report()
    }

    pub fn open_udp_session(self) -> Result<Hysteria2UdpSessionLease, String> {
        if !self.auth_report().udp_enabled {
            return Err("Hysteria2 shared transport did not negotiate UDP support".to_owned());
        }
        let manager = Arc::clone(&self.transport.udp_sessions);
        let (session_id, receiver, registration) = manager.register()?;
        Ok(Hysteria2UdpSessionLease {
            transport: self,
            session_id,
            receiver,
            manager,
            _registration: registration,
        })
    }
}

pub struct Hysteria2UdpSessionLease {
    transport: Hysteria2TransportLease,
    session_id: u32,
    receiver: mpsc::Receiver<Hysteria2QueuedUdpMessage>,
    manager: Arc<Hysteria2UdpSessionManager>,
    _registration: Hysteria2UdpSessionRegistration,
}

impl Hysteria2UdpSessionLease {
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn connection(&self) -> &quinn::Connection {
        self.transport.connection()
    }

    pub fn try_receive(&mut self) -> Result<Option<Hysteria2UdpMessage>, String> {
        if self.manager.is_closed() {
            return Err("Hysteria2 UDP transport owner is closed".to_owned());
        }
        match self.receiver.try_recv() {
            Ok(message) => Ok(Some(message.into_message())),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                Err("Hysteria2 UDP transport owner is closed".to_owned())
            }
        }
    }

    pub async fn receive_until(
        &mut self,
        expiration: Option<Instant>,
    ) -> Result<Option<Hysteria2UdpMessage>, String> {
        if self.manager.is_closed() {
            return Err("Hysteria2 UDP transport owner is closed".to_owned());
        }
        let Some(expiration) = expiration else {
            return self
                .receiver
                .recv()
                .await
                .map(Hysteria2QueuedUdpMessage::into_message)
                .map(Some)
                .ok_or_else(|| "Hysteria2 UDP transport owner is closed".to_owned());
        };
        tokio::select! {
            message = self.receiver.recv() => message
                .map(Hysteria2QueuedUdpMessage::into_message)
                .map(Some)
                .ok_or_else(|| "Hysteria2 UDP transport owner is closed".to_owned()),
            _ = time::sleep_until(time::Instant::from_std(expiration)) => Ok(None),
        }
    }
}

struct Hysteria2OwnedTransport {
    shared: Arc<Hysteria2SharedTransport>,
    cell: Arc<Hysteria2OwnerCell>,
    _auth_session: Hysteria2AuthenticatedSession,
}

struct Hysteria2BuildCommand {
    key: Hysteria2OwnerKey,
    cell: Arc<Hysteria2OwnerCell>,
    builder: SingleFlightBuilder<Hysteria2SharedTransport>,
    binding: ResidentProxyBinding,
    caller: QuicEndpointCallerClass,
    deadline: AbsoluteDeadline,
    response: oneshot::Sender<Result<Arc<Hysteria2SharedTransport>, String>>,
}

enum Hysteria2OwnerCommand {
    Build(Hysteria2BuildCommand),
}

struct Hysteria2BuildCompletion {
    key: Hysteria2OwnerKey,
    owner: Option<Hysteria2OwnedTransport>,
    quiescent_cell: Option<Hysteria2QuiescentOwnerCell>,
}

struct Hysteria2QuiescentOwnerCell {
    cell: Arc<Hysteria2OwnerCell>,
    revision: u64,
}

enum Hysteria2TransportEvent {
    Closed {
        key: Hysteria2OwnerKey,
        instance_id: u64,
    },
}

enum Hysteria2RegistryTaskCompletion {
    Build(Hysteria2BuildCompletion),
    Transport(Hysteria2TransportEvent),
}

#[derive(Clone)]
pub struct Hysteria2OwnerRegistryHandle {
    generation: OwnerGeneration,
    sender: mpsc::Sender<Hysteria2OwnerCommand>,
    index: Arc<Mutex<Hysteria2OwnerIndex>>,
    cancellation: OwnerCancellationSignal,
    resources: Hysteria2OwnerResourceProfile,
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
}

impl Hysteria2OwnerRegistryHandle {
    #[cfg(any(test, feature = "test-support"))]
    pub fn resource_profile_for_test(&self) -> Hysteria2OwnerResourceProfile {
        self.resources
    }

    pub async fn acquire(
        &self,
        binding: ResidentProxyBinding,
        caller: QuicEndpointCallerClass,
        deadline: AbsoluteDeadline,
    ) -> Result<Hysteria2TransportLease, String> {
        let mut key = Hysteria2OwnerKey::for_binding(&binding);
        // A saturated stream connection can overflow the peer's QUIC
        // packet queue. All proxied UDP sessions for this binding share a
        // separate connection under the same binding budget.
        key.datagram_only = caller == QuicEndpointCallerClass::UdpData;
        if key.generation != self.generation {
            return Err(format!(
                "Hysteria2 owner generation mismatch: requested={} active={}",
                key.generation.get(),
                self.generation.get()
            ));
        }
        let (cell, decision) = {
            let mut index = self
                .index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if index.draining {
                return Err("Hysteria2 owner registry is draining".to_owned());
            }
            let cell = if let Some(cell) = index.cells.get(&key) {
                Arc::clone(cell)
            } else {
                if !index.admits_new_cell(key, self.resources.owner_limit()) {
                    self.metrics
                        .owner_limit_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(format!(
                        "Hysteria2 owner budget is full ({} bindings)",
                        self.resources.owner_limit()
                    ));
                }
                let cell = Arc::new(Hysteria2OwnerCell::new());
                index.cells.insert(key, Arc::clone(&cell));
                cell
            };
            let decision = cell
                .begin_or_observe(deadline, &self.cancellation)
                .map_err(single_flight_error)?;
            (cell, decision)
        };

        match decision {
            SingleFlightDecision::Ready(owner) => {
                self.metrics
                    .cumulative_reuses
                    .fetch_add(1, Ordering::Relaxed);
                owner.try_lease()
            }
            SingleFlightDecision::Observe(observer) => {
                let owner = observer.wait().await.map_err(single_flight_error)?;
                self.metrics
                    .cumulative_reuses
                    .fetch_add(1, Ordering::Relaxed);
                owner.try_lease()
            }
            SingleFlightDecision::Build(builder) => {
                let (response, receiver) = oneshot::channel();
                let command = Hysteria2OwnerCommand::Build(Hysteria2BuildCommand {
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
                    let Hysteria2OwnerCommand::Build(command) = err.into_inner();
                    command.builder.publish_failed(PhysicalOwnerFailure::new(
                        OwnerFailureClass::Resource,
                        "hysteria2-owner-command-queue",
                    ));
                    if let Ok(snapshot) = cell.prepare_retry() {
                        registry::record_quiescent_owner_cell_removal(
                            &self.index,
                            &self.metrics,
                            key,
                            &cell,
                            snapshot.revision,
                        );
                    }
                    return Err("Hysteria2 owner command queue is unavailable".to_owned());
                }
                let owner = receiver.await.map_err(|_| {
                    "Hysteria2 owner runtime stopped during acquisition".to_owned()
                })??;
                owner.try_lease()
            }
        }
    }
}

fn single_flight_error(error: SingleFlightError) -> String {
    match error {
        SingleFlightError::Cancelled(reason) => {
            format!("Hysteria2 owner acquisition cancelled: {reason:?}")
        }
        SingleFlightError::Failed(failure) => format!(
            "Hysteria2 owner construction failed: class={:?} operation={}",
            failure.class, failure.operation
        ),
        SingleFlightError::Draining(reason) => {
            format!("Hysteria2 owner registry is draining: {reason:?}")
        }
        SingleFlightError::Closed => "Hysteria2 owner registry is closed".to_owned(),
        SingleFlightError::Superseded => "Hysteria2 owner construction was superseded".to_owned(),
        SingleFlightError::RetryUnavailable(state) => {
            format!("Hysteria2 owner retry is unavailable from state {state:?}")
        }
    }
}

pub fn start_hysteria2_owner_registry(
    generation: u64,
    stop: SharedResidentStopSignal,
    stack_bytes: usize,
) -> Result<(Hysteria2OwnerRegistryHandle, JoinHandle<()>), String> {
    let generation = OwnerGeneration::new(generation);
    let resources = Hysteria2OwnerResourceProfile::selected();
    let (sender, receiver) = mpsc::channel(resources.command_queue_depth().max(1));
    let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
    let cancellation = OwnerCancellationSignal::new();
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let handle = Hysteria2OwnerRegistryHandle {
        generation,
        sender,
        index: Arc::clone(&index),
        cancellation: cancellation.clone(),
        resources,
        metrics: Arc::clone(&metrics),
    };
    let (initialized, initialization) = std::sync::mpsc::sync_channel(1);
    let thread = std::thread::Builder::new()
        .name(format!("resident-hysteria2-owner-{}", generation.get()))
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
                    let _ = initialized
                        .send(Err(format!("build Hysteria2 owner Tokio runtime: {err}")));
                    return;
                }
            };
            runtime.block_on(run_hysteria2_owner_registry(
                generation,
                receiver,
                index,
                cancellation,
                resources,
                metrics,
                stop,
            ));
        })
        .map_err(|err| format!("spawn Hysteria2 owner runtime: {err}"))?;
    initialization
        .recv()
        .map_err(|_| "Hysteria2 owner runtime stopped during initialization".to_owned())??;
    Ok((handle, thread))
}

pub fn start_hysteria2_owner_registry_on(
    runtime: &tokio::runtime::Handle,
    generation: u64,
    stop: SharedResidentStopSignal,
) -> (Hysteria2OwnerRegistryHandle, tokio::task::JoinHandle<()>) {
    let generation = OwnerGeneration::new(generation);
    let resources = Hysteria2OwnerResourceProfile::selected();
    let (sender, receiver) = mpsc::channel(resources.command_queue_depth().max(1));
    let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
    let cancellation = OwnerCancellationSignal::new();
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let handle = Hysteria2OwnerRegistryHandle {
        generation,
        sender,
        index: Arc::clone(&index),
        cancellation: cancellation.clone(),
        resources,
        metrics: Arc::clone(&metrics),
    };
    let task = runtime.spawn(run_hysteria2_owner_registry(
        generation,
        receiver,
        index,
        cancellation,
        resources,
        metrics,
        stop,
    ));
    (handle, task)
}

struct Hysteria2OwnerBuildError {
    class: OwnerFailureClass,
    operation: &'static str,
    detail: String,
    cleanup_endpoint: Option<ObservedQuicEndpoint>,
}

impl Hysteria2OwnerBuildError {
    fn new(class: OwnerFailureClass, operation: &'static str, detail: impl Into<String>) -> Self {
        Self {
            class,
            operation,
            detail: detail.into(),
            cleanup_endpoint: None,
        }
    }

    fn with_cleanup_endpoint(
        class: OwnerFailureClass,
        operation: &'static str,
        detail: impl Into<String>,
        cleanup_endpoint: ObservedQuicEndpoint,
    ) -> Self {
        Self {
            class,
            operation,
            detail: detail.into(),
            cleanup_endpoint: Some(cleanup_endpoint),
        }
    }

    fn from_failure(failure: Hysteria2Failure) -> Self {
        Self::new(
            failure.owner_failure_class(),
            failure.operation(),
            failure.to_string(),
        )
    }

    fn from_failure_with_cleanup(
        failure: Hysteria2Failure,
        cleanup_endpoint: ObservedQuicEndpoint,
    ) -> Self {
        Self::with_cleanup_endpoint(
            failure.owner_failure_class(),
            failure.operation(),
            failure.to_string(),
            cleanup_endpoint,
        )
    }
}

#[allow(clippy::too_many_arguments, clippy::result_large_err)] // Error owns endpoint cleanup.
async fn build_hysteria2_transport(
    key: Hysteria2OwnerKey,
    binding: ResidentProxyBinding,
    caller: QuicEndpointCallerClass,
    deadline: AbsoluteDeadline,
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    resources: Hysteria2OwnerResourceProfile,
    cancellation: OwnerCancellationSignal,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) -> Result<(Hysteria2SharedTransport, Hysteria2AuthenticatedSession), Hysteria2OwnerBuildError> {
    let proxy = binding.plan();
    let vless_carrier =
        proxy
            .vless_hysteria
            .as_ref()
            .map(|vless| ResidentProxyProtocolPlan::Hysteria2QuicTcp {
                auth: vless.auth.clone(),
                tls_identity: vless.tls.clone(),
                max_tx: 0,
                max_rx: 0,
                congestion: Default::default(),
                obfs: dae_resident_model::ResidentHysteria2ObfsPlan::none(),
                port_hop_ports: Vec::new(),
                port_hop_interval: std::time::Duration::ZERO,
            });
    let ResidentProxyProtocolPlan::Hysteria2QuicTcp {
        auth,
        tls_identity,
        max_tx,
        max_rx,
        congestion,
        obfs,
        port_hop_ports,
        port_hop_interval,
    } = vless_carrier.as_ref().unwrap_or(&proxy.handler)
    else {
        return Err(Hysteria2OwnerBuildError::from_failure(
            Hysteria2Failure::new(
                Hysteria2FailureClass::Configuration,
                "hysteria2-owner-shape",
                "Hysteria2 owner received a non-Hysteria2 proxy shape",
            ),
        ));
    };
    let congestion_runtime = Arc::new(
        Hysteria2CongestionRuntime::new(*congestion, *max_tx, *max_rx).map_err(|_| {
            Hysteria2OwnerBuildError::from_failure(Hysteria2Failure::new(
                Hysteria2FailureClass::Configuration,
                "hysteria2-owner-congestion",
                "Hysteria2 congestion configuration is invalid",
            ))
        })?,
    );
    let connected = open_hysteria2_quic_connection_candidates_async(
        Hysteria2QuicConnectionRequest {
            proxy,
            generation: binding.runtime_generation(),
            mark: binding.effective_socket_mark(),
            obfs,
            port_hop_ports,
            port_hop_interval: *port_hop_interval,
            tls_identity,
            congestion: Arc::clone(&congestion_runtime),
            resources,
            port_hopping_metrics: Arc::clone(&metrics.port_hopping),
            caller,
            cancellation: &cancellation,
            session_cache,
        },
        deadline,
    )
    .await
    .map_err(|connection_failure| {
        let (failure, cleanup_endpoint) = connection_failure.into_parts();
        if let Some(endpoint) = cleanup_endpoint {
            Hysteria2OwnerBuildError::from_failure_with_cleanup(failure, endpoint)
        } else {
            Hysteria2OwnerBuildError::from_failure(failure)
        }
    })?;
    let ResidentConnectedQuicEndpoint {
        remote,
        endpoint,
        connection,
    } = connected;
    let remaining = match deadline.remaining_at(Instant::now()) {
        Some(remaining) => remaining,
        None => {
            endpoint.mark_failed();
            endpoint.close(0_u32.into(), b"hysteria2 owner auth deadline elapsed");
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                Hysteria2Failure::new(
                    Hysteria2FailureClass::Deadline,
                    "hysteria2-owner-auth-deadline",
                    "Hysteria2 owner authentication deadline elapsed",
                ),
                endpoint,
            ));
        }
    };
    let cancellation_guard = endpoint.cancellation_guard();
    let auth_result = tokio::select! {
        result = time::timeout(
            remaining,
            authenticate_hysteria2_connection(
                connection.clone(),
                auth,
                congestion_runtime.requested_rx(),
            ),
        ) => result,
        reason = cancellation.cancelled() => {
            endpoint.mark_failed();
            connection.close(0x101_u32.into(), b"hysteria2 owner auth cancelled");
            let failure = match reason {
                dae_runtime_control::OwnerCancellation::GenerationDraining => Hysteria2Failure::new(
                    Hysteria2FailureClass::Draining,
                    "hysteria2-owner-auth-draining",
                    "Hysteria2 owner generation drained during authentication",
                ),
                _ => Hysteria2Failure::new(
                    Hysteria2FailureClass::Cancelled,
                    "hysteria2-owner-auth-cancelled",
                    "Hysteria2 owner authentication was cancelled",
                ),
            };
            cancellation_guard.disarm();
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                failure, endpoint,
            ));
        }
    };
    cancellation_guard.disarm();
    let auth_session = match auth_result {
        Ok(Ok(session)) if session.report().auth_ok => session,
        Ok(Ok(_session)) => {
            endpoint.mark_failed();
            connection.close(0x101_u32.into(), b"hysteria2 owner auth rejected");
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                Hysteria2Failure::new(
                    Hysteria2FailureClass::Http3Authentication,
                    "hysteria2-owner-auth-status",
                    "Hysteria2 owner authentication rejected",
                ),
                endpoint,
            ));
        }
        Ok(Err(_err)) => {
            endpoint.mark_failed();
            connection.close(0x101_u32.into(), b"hysteria2 owner auth failed");
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                Hysteria2Failure::new(
                    Hysteria2FailureClass::Http3Authentication,
                    "hysteria2-owner-auth",
                    "Hysteria2 owner authentication exchange failed",
                ),
                endpoint,
            ));
        }
        Err(_) => {
            endpoint.mark_failed();
            connection.close(0x101_u32.into(), b"hysteria2 owner auth timeout");
            return Err(Hysteria2OwnerBuildError::from_failure_with_cleanup(
                Hysteria2Failure::new(
                    Hysteria2FailureClass::Deadline,
                    "hysteria2-owner-auth-timeout",
                    "Hysteria2 owner authentication timeout",
                ),
                endpoint,
            ));
        }
    };
    congestion_runtime
        .apply_server_response(auth_session.report().rx_auto, auth_session.report().rx);
    endpoint.mark_ready();
    let auth_report = auth_session.report().clone();
    let congestion = congestion_runtime.negotiation();
    let congestion_observation = metrics.congestion_negotiated(congestion);
    let identity = key.redacted_identity();
    let instance_id = metrics.next_transport_instance();
    Ok((
        Hysteria2SharedTransport {
            instance_id,
            _identity: identity,
            remote,
            endpoint,
            connection,
            auth_report,
            _congestion_observation: congestion_observation,
            leases: Hysteria2LogicalLeaseAdmission::new(
                resources.logical_lease_limit(),
                Arc::clone(&metrics),
            ),
            udp_sessions: Hysteria2UdpSessionManager::new(key.generation, resources, metrics),
        },
        auth_session,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_key_is_generation_and_normalized_identity_scoped() {
        let first = Hysteria2OwnerKey::fixture(7, b"node-a");
        let same = Hysteria2OwnerKey::fixture(7, b"node-a");
        let next_generation = Hysteria2OwnerKey::fixture(8, b"node-a");
        let other_node = Hysteria2OwnerKey::fixture(7, b"node-b");
        assert_eq!(first, same);
        assert_ne!(first, next_generation);
        assert_ne!(first, other_node);
        assert!(!format!("{first:?}").contains("node-a"));
    }

    #[test]
    fn logical_lease_admission_reconciles_after_drop() {
        let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
        let admission = Hysteria2LogicalLeaseAdmission::new(Some(2), Arc::clone(&metrics));
        let first = admission.reserve().unwrap();
        let second = admission.reserve().unwrap();
        let Err(error) = admission.reserve() else {
            panic!("the third logical lease must exceed the configured budget");
        };
        assert!(error.contains("budget is full"));
        assert_eq!(admission.active.load(Ordering::Relaxed), 2);
        assert_eq!(admission.high_water.load(Ordering::Relaxed), 2);
        drop(first);
        assert_eq!(admission.active.load(Ordering::Relaxed), 1);
        drop(second);
        assert_eq!(admission.active.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.active_leases.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.logical_lease_rejections.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn automatic_logical_lease_admission_exceeds_old_profile_watermarks_and_reconciles() {
        let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
        let admission = Hysteria2LogicalLeaseAdmission::new(None, Arc::clone(&metrics));
        let reservations = (0..8_192)
            .map(|_| admission.reserve().unwrap())
            .collect::<Vec<_>>();

        assert_eq!(admission.active.load(Ordering::Relaxed), 8_192);
        assert_eq!(admission.high_water.load(Ordering::Relaxed), 8_192);
        assert_eq!(metrics.logical_lease_rejections.load(Ordering::Relaxed), 0);
        drop(reservations);
        assert_eq!(admission.active.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.active_leases.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn empty_registry_runtime_is_owned_and_joinable() {
        let stop = ResidentStopSignal::shared();
        let (handle, thread) = start_hysteria2_owner_registry(
            9_901,
            Arc::clone(&stop),
            RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
        )
        .unwrap();
        let snapshot = handle.metrics_snapshot();
        assert_eq!(snapshot["generation"], 9_901);
        assert_eq!(snapshot["activeOwners"], 0);
        stop.store(true, Ordering::Relaxed);
        thread.join().unwrap();
        let snapshot = handle.metrics_snapshot();
        assert_eq!(snapshot["draining"], true);
        assert_eq!(snapshot["activeOwners"], 0);
        assert_eq!(snapshot["activeLogicalLeases"], 0);
    }

    #[test]
    fn daemon_hysteria2_consumers_receive_the_generation_owner_handle() {
        let consumers = [
            include_str!("../../dae-resident-dataplane/src/runtime/generation_builder.rs"),
            include_str!("../../dae-resident-tcp/src/proxy_fetch.rs"),
            include_str!("../../dae-resident-udp/src/udp/session_actor.rs"),
            include_str!("../../dae-resident-dataplane/src/udp/proxy_dns_forwarder.rs"),
            include_str!("../../dae-resident-dataplane/src/runtime/health_scheduler.rs"),
            include_str!("../../dae-resident-dataplane/src/probe/native_tcp/quic_stream.rs"),
        ];
        for source in consumers {
            assert!(
                source.contains("hysteria2_owner_registry"),
                "every production Hysteria2 consumer must receive an explicit owner registry"
            );
        }
        let subscription = include_str!("../../dae-resident-dataplane/src/subscription_fetch.rs");
        let control_owners =
            include_str!("../../dae-resident-dataplane/src/control_transport_owners/mod.rs");
        let requirements = include_str!(
            "../../dae-resident-dataplane/src/control_transport_owners/requirements.rs"
        );
        assert!(subscription.contains("ControlTransportOwners"));
        assert!(subscription.contains("registries.hysteria2()"));
        assert!(control_owners.contains("start_hysteria2_owner_registry_on"));
        assert!(requirements.contains("Hysteria2QuicTcp"));
        assert!(
            include_str!("../../dae-resident-udp/src/udp/session_executor/quic.rs")
                .contains("Hysteria2UdpSessionLease")
        );
        assert!(
            include_str!("../../dae-resident-tcp/src/proxy_dispatch/quic_handlers.rs")
                .contains("Hysteria2OwnerRegistryHandle")
        );
    }
}
