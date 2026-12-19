use super::*;

const QUIC_CANDIDATE_RACE_WIDTH: usize = 2;
const LOW_MEMORY_QUIC_CANDIDATE_STAGGER_MILLISECONDS: u64 = 250;
const BALANCED_QUIC_CANDIDATE_STAGGER_MILLISECONDS: u64 = 225;
const HIGH_PERFORMANCE_QUIC_CANDIDATE_STAGGER_MILLISECONDS: u64 = 200;
const LOW_MEMORY_QUIC_UDP_FRAGMENT_PENDING_PACKETS: usize = 16;
const BALANCED_QUIC_UDP_FRAGMENT_PENDING_PACKETS: usize = 64;
const HIGH_PERFORMANCE_QUIC_UDP_FRAGMENT_PENDING_PACKETS: usize = 256;
const LOW_MEMORY_QUIC_UDP_FRAGMENT_PENDING_BYTES: usize = 128 * 1024;
const BALANCED_QUIC_UDP_FRAGMENT_PENDING_BYTES: usize = 512 * 1024;
const HIGH_PERFORMANCE_QUIC_UDP_FRAGMENT_PENDING_BYTES: usize = 2 * 1024 * 1024;
const LOW_MEMORY_QUIC_UDP_PACKET_ID_LEASE_RANGES: usize = 256;
const BALANCED_QUIC_UDP_PACKET_ID_LEASE_RANGES: usize = 1_024;
const HIGH_PERFORMANCE_QUIC_UDP_PACKET_ID_LEASE_RANGES: usize = 4_096;
const LOW_MEMORY_QUIC_UDP_PMTU_RETRIES: usize = 2;
const BALANCED_QUIC_UDP_PMTU_RETRIES: usize = 3;
const HIGH_PERFORMANCE_QUIC_UDP_PMTU_RETRIES: usize = 4;
const QUIC_UDP_FRAGMENT_TTL_SECONDS: u64 = 10;
const QUIC_UDP_PACKET_ID_LEASE_TTL_SECONDS: u64 = 10;
const QUIC_UDP_FRAGMENT_QUARANTINE_TTL_SECONDS: u64 = 10;
const LOW_MEMORY_HYSTERIA2_OWNER_LIMIT: usize = 8;
const BALANCED_HYSTERIA2_OWNER_LIMIT: usize = 32;
const HIGH_PERFORMANCE_HYSTERIA2_OWNER_LIMIT: usize = 128;
const LOW_MEMORY_HYSTERIA2_OWNER_COMMAND_QUEUE_DEPTH: usize = 64;
const BALANCED_HYSTERIA2_OWNER_COMMAND_QUEUE_DEPTH: usize = 256;
const HIGH_PERFORMANCE_HYSTERIA2_OWNER_COMMAND_QUEUE_DEPTH: usize = 1_024;
const LOW_MEMORY_HYSTERIA2_LOGICAL_LEASE_SOFT_WATERMARK: usize = 128;
const BALANCED_HYSTERIA2_LOGICAL_LEASE_SOFT_WATERMARK: usize = 1_024;
const HIGH_PERFORMANCE_HYSTERIA2_LOGICAL_LEASE_SOFT_WATERMARK: usize = 4_096;
const LOW_MEMORY_HYSTERIA2_UDP_SESSION_SOFT_WATERMARK: usize = 32;
const BALANCED_HYSTERIA2_UDP_SESSION_SOFT_WATERMARK: usize = 512;
const HIGH_PERFORMANCE_HYSTERIA2_UDP_SESSION_SOFT_WATERMARK: usize = 1_024;
const LOW_MEMORY_HYSTERIA2_UDP_SESSION_QUEUE_DEPTH: usize = 32;
const BALANCED_HYSTERIA2_UDP_SESSION_QUEUE_DEPTH: usize = 128;
const HIGH_PERFORMANCE_HYSTERIA2_UDP_SESSION_QUEUE_DEPTH: usize = 256;
const LOW_MEMORY_HYSTERIA2_UDP_SESSION_QUEUE_BYTES: usize = 128 * 1024;
const BALANCED_HYSTERIA2_UDP_SESSION_QUEUE_BYTES: usize = 256 * 1024;
const HIGH_PERFORMANCE_HYSTERIA2_UDP_SESSION_QUEUE_BYTES: usize = 512 * 1024;
const LOW_MEMORY_HYSTERIA2_UDP_OWNER_QUEUE_BYTES: usize = 2 * 1024 * 1024;
const BALANCED_HYSTERIA2_UDP_OWNER_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const HIGH_PERFORMANCE_HYSTERIA2_UDP_OWNER_QUEUE_BYTES: usize = 64 * 1024 * 1024;
const LOW_MEMORY_HYSTERIA2_UDP_SESSION_QUARANTINE_LIMIT: usize = 128;
const BALANCED_HYSTERIA2_UDP_SESSION_QUARANTINE_LIMIT: usize = 1_024;
const HIGH_PERFORMANCE_HYSTERIA2_UDP_SESSION_QUARANTINE_LIMIT: usize = 4_096;
const HYSTERIA2_UDP_SESSION_QUARANTINE_TTL_SECONDS: u64 = 10;
const LOW_MEMORY_HYSTERIA2_RETRY_COOLDOWN_SECONDS: u64 = 5;
const BALANCED_HYSTERIA2_RETRY_COOLDOWN_SECONDS: u64 = 3;
const HIGH_PERFORMANCE_HYSTERIA2_RETRY_COOLDOWN_SECONDS: u64 = 1;
const LOW_MEMORY_HYSTERIA2_INITIAL_CONNECT_ATTEMPT_LIMIT: usize = 2;
const BALANCED_HYSTERIA2_INITIAL_CONNECT_ATTEMPT_LIMIT: usize = 4;
const HIGH_PERFORMANCE_HYSTERIA2_INITIAL_CONNECT_ATTEMPT_LIMIT: usize = 8;
const HYSTERIA2_PORT_HOP_TRANSITION_SOCKET_LIMIT: usize = 3;
const LOW_MEMORY_TUIC_OWNER_LIMIT: usize = 8;
const BALANCED_TUIC_OWNER_LIMIT: usize = 32;
const HIGH_PERFORMANCE_TUIC_OWNER_LIMIT: usize = 128;
const LOW_MEMORY_JUICITY_OWNER_LIMIT: usize = 8;
const BALANCED_JUICITY_OWNER_LIMIT: usize = 32;
const HIGH_PERFORMANCE_JUICITY_OWNER_LIMIT: usize = 128;
const LOW_MEMORY_JUICITY_CONNECTIONS_PER_POOL: usize = 2;
const BALANCED_JUICITY_CONNECTIONS_PER_POOL: usize = 4;
const HIGH_PERFORMANCE_JUICITY_CONNECTIONS_PER_POOL: usize = 8;
const LOW_MEMORY_JUICITY_LOGICAL_STREAMS_PER_CONNECTION: usize = 24;
const BALANCED_JUICITY_LOGICAL_STREAMS_PER_CONNECTION: usize = 64;
const HIGH_PERFORMANCE_JUICITY_LOGICAL_STREAMS_PER_CONNECTION: usize = 128;
const LOW_MEMORY_JUICITY_RESERVED_STREAMS_PER_CONNECTION: usize = 1;
const BALANCED_JUICITY_RESERVED_STREAMS_PER_CONNECTION: usize = 3;
const HIGH_PERFORMANCE_JUICITY_RESERVED_STREAMS_PER_CONNECTION: usize = 5;
const LOW_MEMORY_JUICITY_OWNER_COMMAND_QUEUE_DEPTH: usize = 32;
const BALANCED_JUICITY_OWNER_COMMAND_QUEUE_DEPTH: usize = 128;
const HIGH_PERFORMANCE_JUICITY_OWNER_COMMAND_QUEUE_DEPTH: usize = 512;
const LOW_MEMORY_JUICITY_RETRY_COOLDOWN_SECONDS: u64 = 5;
const BALANCED_JUICITY_RETRY_COOLDOWN_SECONDS: u64 = 3;
const HIGH_PERFORMANCE_JUICITY_RETRY_COOLDOWN_SECONDS: u64 = 1;
const LOW_MEMORY_TUIC_OWNER_COMMAND_QUEUE_DEPTH: usize = 64;
const BALANCED_TUIC_OWNER_COMMAND_QUEUE_DEPTH: usize = 256;
const HIGH_PERFORMANCE_TUIC_OWNER_COMMAND_QUEUE_DEPTH: usize = 1_024;
const LOW_MEMORY_TUIC_LOGICAL_LEASE_LIMIT: usize = 128;
const BALANCED_TUIC_LOGICAL_LEASE_LIMIT: usize = 1_024;
const HIGH_PERFORMANCE_TUIC_LOGICAL_LEASE_LIMIT: usize = 4_096;
const LOW_MEMORY_TUIC_UDP_ASSOCIATION_LIMIT: usize = 32;
const BALANCED_TUIC_UDP_ASSOCIATION_LIMIT: usize = 256;
const HIGH_PERFORMANCE_TUIC_UDP_ASSOCIATION_LIMIT: usize = 1_024;
const LOW_MEMORY_TUIC_UDP_ASSOCIATION_QUEUE_DEPTH: usize = 32;
const BALANCED_TUIC_UDP_ASSOCIATION_QUEUE_DEPTH: usize = 128;
const HIGH_PERFORMANCE_TUIC_UDP_ASSOCIATION_QUEUE_DEPTH: usize = 256;
const LOW_MEMORY_TUIC_UDP_ASSOCIATION_QUEUE_BYTES: usize = 128 * 1024;
const BALANCED_TUIC_UDP_ASSOCIATION_QUEUE_BYTES: usize = 256 * 1024;
const HIGH_PERFORMANCE_TUIC_UDP_ASSOCIATION_QUEUE_BYTES: usize = 512 * 1024;
const LOW_MEMORY_TUIC_UDP_OWNER_QUEUE_BYTES: usize = 2 * 1024 * 1024;
const BALANCED_TUIC_UDP_OWNER_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const HIGH_PERFORMANCE_TUIC_UDP_OWNER_QUEUE_BYTES: usize = 64 * 1024 * 1024;
const LOW_MEMORY_TUIC_ASSOCIATION_QUARANTINE_LIMIT: usize = 128;
const BALANCED_TUIC_ASSOCIATION_QUARANTINE_LIMIT: usize = 1_024;
const HIGH_PERFORMANCE_TUIC_ASSOCIATION_QUARANTINE_LIMIT: usize = 4_096;
const TUIC_ASSOCIATION_QUARANTINE_TTL_SECONDS: u64 = 10;
const LOW_MEMORY_TUIC_RETRY_COOLDOWN_SECONDS: u64 = 5;
const BALANCED_TUIC_RETRY_COOLDOWN_SECONDS: u64 = 3;
const HIGH_PERFORMANCE_TUIC_RETRY_COOLDOWN_SECONDS: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicCandidateRaceResourceProfile {
    max_in_flight: usize,
    stagger: Duration,
}

impl QuicCandidateRaceResourceProfile {
    pub fn selected() -> Self {
        Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
    }

    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        let stagger_milliseconds = match profile {
            ResidentRuntimeProfile::LowMemory => LOW_MEMORY_QUIC_CANDIDATE_STAGGER_MILLISECONDS,
            ResidentRuntimeProfile::Balanced => BALANCED_QUIC_CANDIDATE_STAGGER_MILLISECONDS,
            ResidentRuntimeProfile::HighPerformance => {
                HIGH_PERFORMANCE_QUIC_CANDIDATE_STAGGER_MILLISECONDS
            }
        };
        Self {
            max_in_flight: QUIC_CANDIDATE_RACE_WIDTH,
            stagger: Duration::from_millis(stagger_milliseconds),
        }
    }

    pub const fn max_in_flight(self) -> usize {
        self.max_in_flight
    }

    pub const fn stagger(self) -> Duration {
        self.stagger
    }

    #[cfg(any(test, feature = "test-support"))]
    pub const fn for_test(max_in_flight: usize, stagger: Duration) -> Self {
        Self {
            max_in_flight,
            stagger,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicUdpDatagramResourceProfile {
    pending_fragment_packets: usize,
    pending_fragment_bytes: usize,
    packet_id_lease_ranges: usize,
    pmtu_retries: usize,
    fragment_ttl: Duration,
    packet_id_lease_ttl: Duration,
    fragment_quarantine_ttl: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hysteria2OwnerResourceProfile {
    owner_limit: usize,
    command_queue_depth: usize,
    logical_lease_limit: Option<usize>,
    logical_lease_soft_watermark: usize,
    udp_session_limit: Option<usize>,
    udp_session_soft_watermark: usize,
    udp_session_queue_depth: usize,
    udp_session_queue_bytes: usize,
    udp_owner_queue_bytes: usize,
    udp_session_quarantine_limit: usize,
    udp_session_quarantine_ttl: Duration,
    retry_cooldown: Duration,
    initial_connect_attempt_limit: usize,
    port_hop_transition_socket_limit: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TuicOwnerResourceProfile {
    owner_limit: usize,
    command_queue_depth: usize,
    logical_lease_limit: usize,
    udp_association_limit: usize,
    udp_association_queue_depth: usize,
    udp_association_queue_bytes: usize,
    udp_owner_queue_bytes: usize,
    association_quarantine_limit: usize,
    association_quarantine_ttl: Duration,
    retry_cooldown: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JuicityOwnerResourceProfile {
    owner_limit: usize,
    connections_per_pool: usize,
    logical_streams_per_connection: usize,
    reserved_streams_per_connection: usize,
    command_queue_depth: usize,
    retry_cooldown: Duration,
}

impl JuicityOwnerResourceProfile {
    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        match profile {
            ResidentRuntimeProfile::LowMemory => Self {
                owner_limit: LOW_MEMORY_JUICITY_OWNER_LIMIT,
                connections_per_pool: LOW_MEMORY_JUICITY_CONNECTIONS_PER_POOL,
                logical_streams_per_connection: LOW_MEMORY_JUICITY_LOGICAL_STREAMS_PER_CONNECTION,
                reserved_streams_per_connection: LOW_MEMORY_JUICITY_RESERVED_STREAMS_PER_CONNECTION,
                command_queue_depth: LOW_MEMORY_JUICITY_OWNER_COMMAND_QUEUE_DEPTH,
                retry_cooldown: Duration::from_secs(LOW_MEMORY_JUICITY_RETRY_COOLDOWN_SECONDS),
            },
            ResidentRuntimeProfile::Balanced => Self {
                owner_limit: BALANCED_JUICITY_OWNER_LIMIT,
                connections_per_pool: BALANCED_JUICITY_CONNECTIONS_PER_POOL,
                logical_streams_per_connection: BALANCED_JUICITY_LOGICAL_STREAMS_PER_CONNECTION,
                reserved_streams_per_connection: BALANCED_JUICITY_RESERVED_STREAMS_PER_CONNECTION,
                command_queue_depth: BALANCED_JUICITY_OWNER_COMMAND_QUEUE_DEPTH,
                retry_cooldown: Duration::from_secs(BALANCED_JUICITY_RETRY_COOLDOWN_SECONDS),
            },
            ResidentRuntimeProfile::HighPerformance => Self {
                owner_limit: HIGH_PERFORMANCE_JUICITY_OWNER_LIMIT,
                connections_per_pool: HIGH_PERFORMANCE_JUICITY_CONNECTIONS_PER_POOL,
                logical_streams_per_connection:
                    HIGH_PERFORMANCE_JUICITY_LOGICAL_STREAMS_PER_CONNECTION,
                reserved_streams_per_connection:
                    HIGH_PERFORMANCE_JUICITY_RESERVED_STREAMS_PER_CONNECTION,
                command_queue_depth: HIGH_PERFORMANCE_JUICITY_OWNER_COMMAND_QUEUE_DEPTH,
                retry_cooldown: Duration::from_secs(
                    HIGH_PERFORMANCE_JUICITY_RETRY_COOLDOWN_SECONDS,
                ),
            },
        }
    }

    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<JuicityOwnerResourceProfile> =
            std::sync::OnceLock::new();
        *SELECTED.get_or_init(|| {
            Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
        })
    }

    pub const fn owner_limit(self) -> usize {
        self.owner_limit
    }

    #[cfg(any(test, feature = "test-support"))]
    pub const fn with_owner_limit(mut self, owner_limit: usize) -> Self {
        self.owner_limit = owner_limit;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub const fn with_pool_shape(
        mut self,
        connections_per_pool: usize,
        logical_streams_per_connection: usize,
        reserved_streams_per_connection: usize,
    ) -> Self {
        self.connections_per_pool = connections_per_pool;
        self.logical_streams_per_connection = logical_streams_per_connection;
        self.reserved_streams_per_connection = reserved_streams_per_connection;
        self
    }

    pub const fn connections_per_pool(self) -> usize {
        self.connections_per_pool
    }

    pub const fn logical_streams_per_connection(self) -> usize {
        self.logical_streams_per_connection
    }

    pub const fn reserved_streams_per_connection(self) -> usize {
        self.reserved_streams_per_connection
    }

    pub const fn usable_streams_per_connection(self) -> usize {
        self.logical_streams_per_connection
            .saturating_sub(self.reserved_streams_per_connection)
    }

    pub const fn command_queue_depth(self) -> usize {
        self.command_queue_depth
    }

    pub const fn retry_cooldown(self) -> Duration {
        self.retry_cooldown
    }
}

impl TuicOwnerResourceProfile {
    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        match profile {
            ResidentRuntimeProfile::LowMemory => Self {
                owner_limit: LOW_MEMORY_TUIC_OWNER_LIMIT,
                command_queue_depth: LOW_MEMORY_TUIC_OWNER_COMMAND_QUEUE_DEPTH,
                logical_lease_limit: LOW_MEMORY_TUIC_LOGICAL_LEASE_LIMIT,
                udp_association_limit: LOW_MEMORY_TUIC_UDP_ASSOCIATION_LIMIT,
                udp_association_queue_depth: LOW_MEMORY_TUIC_UDP_ASSOCIATION_QUEUE_DEPTH,
                udp_association_queue_bytes: LOW_MEMORY_TUIC_UDP_ASSOCIATION_QUEUE_BYTES,
                udp_owner_queue_bytes: LOW_MEMORY_TUIC_UDP_OWNER_QUEUE_BYTES,
                association_quarantine_limit: LOW_MEMORY_TUIC_ASSOCIATION_QUARANTINE_LIMIT,
                association_quarantine_ttl: Duration::from_secs(
                    TUIC_ASSOCIATION_QUARANTINE_TTL_SECONDS,
                ),
                retry_cooldown: Duration::from_secs(LOW_MEMORY_TUIC_RETRY_COOLDOWN_SECONDS),
            },
            ResidentRuntimeProfile::Balanced => Self {
                owner_limit: BALANCED_TUIC_OWNER_LIMIT,
                command_queue_depth: BALANCED_TUIC_OWNER_COMMAND_QUEUE_DEPTH,
                logical_lease_limit: BALANCED_TUIC_LOGICAL_LEASE_LIMIT,
                udp_association_limit: BALANCED_TUIC_UDP_ASSOCIATION_LIMIT,
                udp_association_queue_depth: BALANCED_TUIC_UDP_ASSOCIATION_QUEUE_DEPTH,
                udp_association_queue_bytes: BALANCED_TUIC_UDP_ASSOCIATION_QUEUE_BYTES,
                udp_owner_queue_bytes: BALANCED_TUIC_UDP_OWNER_QUEUE_BYTES,
                association_quarantine_limit: BALANCED_TUIC_ASSOCIATION_QUARANTINE_LIMIT,
                association_quarantine_ttl: Duration::from_secs(
                    TUIC_ASSOCIATION_QUARANTINE_TTL_SECONDS,
                ),
                retry_cooldown: Duration::from_secs(BALANCED_TUIC_RETRY_COOLDOWN_SECONDS),
            },
            ResidentRuntimeProfile::HighPerformance => Self {
                owner_limit: HIGH_PERFORMANCE_TUIC_OWNER_LIMIT,
                command_queue_depth: HIGH_PERFORMANCE_TUIC_OWNER_COMMAND_QUEUE_DEPTH,
                logical_lease_limit: HIGH_PERFORMANCE_TUIC_LOGICAL_LEASE_LIMIT,
                udp_association_limit: HIGH_PERFORMANCE_TUIC_UDP_ASSOCIATION_LIMIT,
                udp_association_queue_depth: HIGH_PERFORMANCE_TUIC_UDP_ASSOCIATION_QUEUE_DEPTH,
                udp_association_queue_bytes: HIGH_PERFORMANCE_TUIC_UDP_ASSOCIATION_QUEUE_BYTES,
                udp_owner_queue_bytes: HIGH_PERFORMANCE_TUIC_UDP_OWNER_QUEUE_BYTES,
                association_quarantine_limit: HIGH_PERFORMANCE_TUIC_ASSOCIATION_QUARANTINE_LIMIT,
                association_quarantine_ttl: Duration::from_secs(
                    TUIC_ASSOCIATION_QUARANTINE_TTL_SECONDS,
                ),
                retry_cooldown: Duration::from_secs(HIGH_PERFORMANCE_TUIC_RETRY_COOLDOWN_SECONDS),
            },
        }
    }

    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<TuicOwnerResourceProfile> = std::sync::OnceLock::new();
        *SELECTED.get_or_init(|| {
            Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
        })
    }

    pub const fn owner_limit(self) -> usize {
        self.owner_limit
    }

    #[cfg(any(test, feature = "test-support"))]
    pub const fn with_owner_limit(mut self, owner_limit: usize) -> Self {
        self.owner_limit = owner_limit;
        self
    }

    pub const fn command_queue_depth(self) -> usize {
        self.command_queue_depth
    }

    pub const fn logical_lease_limit(self) -> usize {
        self.logical_lease_limit
    }

    pub const fn udp_association_limit(self) -> usize {
        self.udp_association_limit
    }

    pub const fn udp_association_queue_depth(self) -> usize {
        self.udp_association_queue_depth
    }

    pub const fn udp_association_queue_bytes(self) -> usize {
        self.udp_association_queue_bytes
    }

    pub const fn udp_owner_queue_bytes(self) -> usize {
        self.udp_owner_queue_bytes
    }

    pub const fn association_quarantine_limit(self) -> usize {
        self.association_quarantine_limit
    }

    pub const fn association_quarantine_ttl(self) -> Duration {
        self.association_quarantine_ttl
    }

    pub const fn retry_cooldown(self) -> Duration {
        self.retry_cooldown
    }
}

impl Hysteria2OwnerResourceProfile {
    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        match profile {
            ResidentRuntimeProfile::LowMemory => Self {
                owner_limit: LOW_MEMORY_HYSTERIA2_OWNER_LIMIT,
                command_queue_depth: LOW_MEMORY_HYSTERIA2_OWNER_COMMAND_QUEUE_DEPTH,
                logical_lease_limit: None,
                logical_lease_soft_watermark: LOW_MEMORY_HYSTERIA2_LOGICAL_LEASE_SOFT_WATERMARK,
                udp_session_limit: None,
                udp_session_soft_watermark: LOW_MEMORY_HYSTERIA2_UDP_SESSION_SOFT_WATERMARK,
                udp_session_queue_depth: LOW_MEMORY_HYSTERIA2_UDP_SESSION_QUEUE_DEPTH,
                udp_session_queue_bytes: LOW_MEMORY_HYSTERIA2_UDP_SESSION_QUEUE_BYTES,
                udp_owner_queue_bytes: LOW_MEMORY_HYSTERIA2_UDP_OWNER_QUEUE_BYTES,
                udp_session_quarantine_limit: LOW_MEMORY_HYSTERIA2_UDP_SESSION_QUARANTINE_LIMIT,
                udp_session_quarantine_ttl: Duration::from_secs(
                    HYSTERIA2_UDP_SESSION_QUARANTINE_TTL_SECONDS,
                ),
                retry_cooldown: Duration::from_secs(LOW_MEMORY_HYSTERIA2_RETRY_COOLDOWN_SECONDS),
                initial_connect_attempt_limit: LOW_MEMORY_HYSTERIA2_INITIAL_CONNECT_ATTEMPT_LIMIT,
                port_hop_transition_socket_limit: HYSTERIA2_PORT_HOP_TRANSITION_SOCKET_LIMIT,
            },
            ResidentRuntimeProfile::Balanced => Self {
                owner_limit: BALANCED_HYSTERIA2_OWNER_LIMIT,
                command_queue_depth: BALANCED_HYSTERIA2_OWNER_COMMAND_QUEUE_DEPTH,
                logical_lease_limit: None,
                logical_lease_soft_watermark: BALANCED_HYSTERIA2_LOGICAL_LEASE_SOFT_WATERMARK,
                udp_session_limit: None,
                udp_session_soft_watermark: BALANCED_HYSTERIA2_UDP_SESSION_SOFT_WATERMARK,
                udp_session_queue_depth: BALANCED_HYSTERIA2_UDP_SESSION_QUEUE_DEPTH,
                udp_session_queue_bytes: BALANCED_HYSTERIA2_UDP_SESSION_QUEUE_BYTES,
                udp_owner_queue_bytes: BALANCED_HYSTERIA2_UDP_OWNER_QUEUE_BYTES,
                udp_session_quarantine_limit: BALANCED_HYSTERIA2_UDP_SESSION_QUARANTINE_LIMIT,
                udp_session_quarantine_ttl: Duration::from_secs(
                    HYSTERIA2_UDP_SESSION_QUARANTINE_TTL_SECONDS,
                ),
                retry_cooldown: Duration::from_secs(BALANCED_HYSTERIA2_RETRY_COOLDOWN_SECONDS),
                initial_connect_attempt_limit: BALANCED_HYSTERIA2_INITIAL_CONNECT_ATTEMPT_LIMIT,
                port_hop_transition_socket_limit: HYSTERIA2_PORT_HOP_TRANSITION_SOCKET_LIMIT,
            },
            ResidentRuntimeProfile::HighPerformance => Self {
                owner_limit: HIGH_PERFORMANCE_HYSTERIA2_OWNER_LIMIT,
                command_queue_depth: HIGH_PERFORMANCE_HYSTERIA2_OWNER_COMMAND_QUEUE_DEPTH,
                logical_lease_limit: None,
                logical_lease_soft_watermark:
                    HIGH_PERFORMANCE_HYSTERIA2_LOGICAL_LEASE_SOFT_WATERMARK,
                udp_session_limit: None,
                udp_session_soft_watermark: HIGH_PERFORMANCE_HYSTERIA2_UDP_SESSION_SOFT_WATERMARK,
                udp_session_queue_depth: HIGH_PERFORMANCE_HYSTERIA2_UDP_SESSION_QUEUE_DEPTH,
                udp_session_queue_bytes: HIGH_PERFORMANCE_HYSTERIA2_UDP_SESSION_QUEUE_BYTES,
                udp_owner_queue_bytes: HIGH_PERFORMANCE_HYSTERIA2_UDP_OWNER_QUEUE_BYTES,
                udp_session_quarantine_limit:
                    HIGH_PERFORMANCE_HYSTERIA2_UDP_SESSION_QUARANTINE_LIMIT,
                udp_session_quarantine_ttl: Duration::from_secs(
                    HYSTERIA2_UDP_SESSION_QUARANTINE_TTL_SECONDS,
                ),
                retry_cooldown: Duration::from_secs(
                    HIGH_PERFORMANCE_HYSTERIA2_RETRY_COOLDOWN_SECONDS,
                ),
                initial_connect_attempt_limit:
                    HIGH_PERFORMANCE_HYSTERIA2_INITIAL_CONNECT_ATTEMPT_LIMIT,
                port_hop_transition_socket_limit: HYSTERIA2_PORT_HOP_TRANSITION_SOCKET_LIMIT,
            },
        }
    }

    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<Hysteria2OwnerResourceProfile> =
            std::sync::OnceLock::new();
        *SELECTED.get_or_init(|| {
            Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
        })
    }

    pub const fn owner_limit(self) -> usize {
        self.owner_limit
    }

    pub const fn command_queue_depth(self) -> usize {
        self.command_queue_depth
    }

    pub const fn logical_lease_limit(self) -> Option<usize> {
        self.logical_lease_limit
    }

    pub const fn logical_lease_soft_watermark(self) -> usize {
        self.logical_lease_soft_watermark
    }

    pub const fn udp_session_limit(self) -> Option<usize> {
        self.udp_session_limit
    }

    pub const fn udp_session_soft_watermark(self) -> usize {
        self.udp_session_soft_watermark
    }

    pub const fn udp_session_queue_depth(self) -> usize {
        self.udp_session_queue_depth
    }

    pub const fn udp_session_queue_bytes(self) -> usize {
        self.udp_session_queue_bytes
    }

    pub const fn udp_owner_queue_bytes(self) -> usize {
        self.udp_owner_queue_bytes
    }

    pub const fn udp_session_quarantine_limit(self) -> usize {
        self.udp_session_quarantine_limit
    }

    pub const fn udp_session_quarantine_ttl(self) -> Duration {
        self.udp_session_quarantine_ttl
    }

    pub const fn retry_cooldown(self) -> Duration {
        self.retry_cooldown
    }

    pub const fn initial_connect_attempt_limit(self) -> usize {
        self.initial_connect_attempt_limit
    }

    pub const fn port_hop_transition_socket_limit(self) -> usize {
        self.port_hop_transition_socket_limit
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_udp_session_limits_for_test(session_limit: usize, queue_depth: usize) -> Self {
        let mut resources = Self::from_runtime_profile(ResidentRuntimeProfile::LowMemory);
        resources.udp_session_limit = Some(session_limit.max(1));
        resources.udp_session_soft_watermark = session_limit.max(1);
        resources.udp_session_queue_depth = queue_depth;
        resources.udp_session_queue_bytes = 4_096;
        resources.udp_owner_queue_bytes = 4_096;
        resources.udp_session_quarantine_limit = session_limit.saturating_mul(2).max(1);
        resources.udp_session_quarantine_ttl = Duration::from_secs(10);
        resources
    }
}

impl QuicUdpDatagramResourceProfile {
    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<QuicUdpDatagramResourceProfile> =
            std::sync::OnceLock::new();
        *SELECTED.get_or_init(|| {
            Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
        })
    }

    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        let (
            pending_fragment_packets,
            pending_fragment_bytes,
            packet_id_lease_ranges,
            pmtu_retries,
        ) = match profile {
            ResidentRuntimeProfile::LowMemory => (
                LOW_MEMORY_QUIC_UDP_FRAGMENT_PENDING_PACKETS,
                LOW_MEMORY_QUIC_UDP_FRAGMENT_PENDING_BYTES,
                LOW_MEMORY_QUIC_UDP_PACKET_ID_LEASE_RANGES,
                LOW_MEMORY_QUIC_UDP_PMTU_RETRIES,
            ),
            ResidentRuntimeProfile::Balanced => (
                BALANCED_QUIC_UDP_FRAGMENT_PENDING_PACKETS,
                BALANCED_QUIC_UDP_FRAGMENT_PENDING_BYTES,
                BALANCED_QUIC_UDP_PACKET_ID_LEASE_RANGES,
                BALANCED_QUIC_UDP_PMTU_RETRIES,
            ),
            ResidentRuntimeProfile::HighPerformance => (
                HIGH_PERFORMANCE_QUIC_UDP_FRAGMENT_PENDING_PACKETS,
                HIGH_PERFORMANCE_QUIC_UDP_FRAGMENT_PENDING_BYTES,
                HIGH_PERFORMANCE_QUIC_UDP_PACKET_ID_LEASE_RANGES,
                HIGH_PERFORMANCE_QUIC_UDP_PMTU_RETRIES,
            ),
        };
        Self {
            pending_fragment_packets,
            pending_fragment_bytes,
            packet_id_lease_ranges,
            pmtu_retries,
            fragment_ttl: Duration::from_secs(QUIC_UDP_FRAGMENT_TTL_SECONDS),
            packet_id_lease_ttl: Duration::from_secs(QUIC_UDP_PACKET_ID_LEASE_TTL_SECONDS),
            fragment_quarantine_ttl: Duration::from_secs(QUIC_UDP_FRAGMENT_QUARANTINE_TTL_SECONDS),
        }
    }

    pub const fn pending_fragment_packets(self) -> usize {
        self.pending_fragment_packets
    }

    pub const fn pending_fragment_bytes(self) -> usize {
        self.pending_fragment_bytes
    }

    /// Maximum lease records, each covering up to 64 contiguous fragment IDs.
    pub const fn packet_id_lease_ranges(self) -> usize {
        self.packet_id_lease_ranges
    }

    pub const fn pmtu_retries(self) -> usize {
        self.pmtu_retries
    }

    pub const fn fragment_ttl(self) -> Duration {
        self.fragment_ttl
    }

    pub const fn packet_id_lease_ttl(self) -> Duration {
        self.packet_id_lease_ttl
    }

    pub const fn fragment_quarantine_ttl(self) -> Duration {
        self.fragment_quarantine_ttl
    }
}
