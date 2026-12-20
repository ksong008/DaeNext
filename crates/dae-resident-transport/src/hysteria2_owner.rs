mod acquire;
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

mod connect;
mod leases;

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

struct Hysteria2LogicalLeaseReservation {
    admission: Option<Arc<Hysteria2LogicalLeaseAdmission>>,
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

pub struct Hysteria2UdpSessionLease {
    transport: Hysteria2TransportLease,
    session_id: u32,
    receiver: mpsc::Receiver<Hysteria2QueuedUdpMessage>,
    manager: Arc<Hysteria2UdpSessionManager>,
    _registration: Hysteria2UdpSessionRegistration,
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

#[cfg(test)]
#[path = "../tests/unit/hysteria2_owner/tests.rs"]
mod tests;
