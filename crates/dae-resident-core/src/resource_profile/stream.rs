use super::*;

const LOW_MEMORY_WEBSOCKET_CONTROL_QUEUE_DEPTH: usize = 2;
const BALANCED_WEBSOCKET_CONTROL_QUEUE_DEPTH: usize = 4;
const HIGH_PERFORMANCE_WEBSOCKET_CONTROL_QUEUE_DEPTH: usize = 8;
const LOW_MEMORY_TCP_RELAY_BUFFER_BYTES: usize = 16 * 1024;
const BALANCED_TCP_RELAY_BUFFER_BYTES: usize = 64 * 1024;
const HIGH_PERFORMANCE_TCP_RELAY_BUFFER_BYTES: usize = 64 * 1024;
const LOW_MEMORY_ANYTLS_OWNER_LIMIT: usize = 8;
const BALANCED_ANYTLS_OWNER_LIMIT: usize = 32;
const HIGH_PERFORMANCE_ANYTLS_OWNER_LIMIT: usize = 128;
const LOW_MEMORY_ANYTLS_COMMAND_QUEUE_DEPTH: usize = 64;
const BALANCED_ANYTLS_COMMAND_QUEUE_DEPTH: usize = 256;
const HIGH_PERFORMANCE_ANYTLS_COMMAND_QUEUE_DEPTH: usize = 1_024;
const ANYTLS_PHYSICAL_CONTROL_QUEUE_DEPTH: usize = 1;
const LOW_MEMORY_ANYTLS_LOGICAL_BUFFER_BYTES: usize = 64 * 1024;
const BALANCED_ANYTLS_LOGICAL_BUFFER_BYTES: usize = 128 * 1024;
const HIGH_PERFORMANCE_ANYTLS_LOGICAL_BUFFER_BYTES: usize = 256 * 1024;
const LOW_MEMORY_ANYTLS_SID_QUARANTINE_LIMIT: usize = 128;
const BALANCED_ANYTLS_SID_QUARANTINE_LIMIT: usize = 1_024;
const HIGH_PERFORMANCE_ANYTLS_SID_QUARANTINE_LIMIT: usize = 4_096;
const ANYTLS_IDLE_SESSION_LIMIT: usize = 1;
const ANYTLS_IDLE_SESSION_TIMEOUT_SECONDS: u64 = 30;
const ANYTLS_IDLE_SESSION_PROBE_THRESHOLD_SECONDS: u64 = 3;
const ANYTLS_IDLE_SESSION_PROBE_TIMEOUT_SECONDS: u64 = 2;
const ANYTLS_SID_QUARANTINE_TTL_SECONDS: u64 = 10;
const LOW_MEMORY_H2_CARRIER_OWNER_LIMIT: usize = 8;
const BALANCED_H2_CARRIER_OWNER_LIMIT: usize = 32;
const HIGH_PERFORMANCE_H2_CARRIER_OWNER_LIMIT: usize = 128;
const LOW_MEMORY_H2_PENDING_OPEN_LIMIT: usize = 64;
const BALANCED_H2_PENDING_OPEN_LIMIT: usize = 256;
const HIGH_PERFORMANCE_H2_PENDING_OPEN_LIMIT: usize = 1_024;
const LOW_MEMORY_H2_STREAM_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;
const BALANCED_H2_STREAM_RECEIVE_WINDOW_BYTES: u32 = 1024 * 1024;
const HIGH_PERFORMANCE_H2_STREAM_RECEIVE_WINDOW_BYTES: u32 = 2 * 1024 * 1024;
const LOW_MEMORY_H2_CONNECTION_RECEIVE_WINDOW_BYTES: u32 = 1024 * 1024;
const BALANCED_H2_CONNECTION_RECEIVE_WINDOW_BYTES: u32 = 4 * 1024 * 1024;
const HIGH_PERFORMANCE_H2_CONNECTION_RECEIVE_WINDOW_BYTES: u32 = 16 * 1024 * 1024;
const LOW_MEMORY_MEEK_RESPONSE_HEADER_BYTES: usize = 8 * 1024;
const BALANCED_MEEK_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
const HIGH_PERFORMANCE_MEEK_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
const LOW_MEMORY_MEEK_RESPONSE_BODY_BYTES: usize = 256 * 1024;
const BALANCED_MEEK_RESPONSE_BODY_BYTES: usize = 1024 * 1024;
const HIGH_PERFORMANCE_MEEK_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;
const LOW_MEMORY_MEEK_OWNER_LIMIT: usize = 8;
const BALANCED_MEEK_OWNER_LIMIT: usize = 32;
const HIGH_PERFORMANCE_MEEK_OWNER_LIMIT: usize = 128;
const LOW_MEMORY_MEEK_IDLE_CONNECTION_LIMIT: usize = 1;
const BALANCED_MEEK_IDLE_CONNECTION_LIMIT: usize = 2;
const HIGH_PERFORMANCE_MEEK_IDLE_CONNECTION_LIMIT: usize = 4;
const LOW_MEMORY_MEEK_IDLE_CONNECTION_TIMEOUT_SECONDS: u64 = 15;
const BALANCED_MEEK_IDLE_CONNECTION_TIMEOUT_SECONDS: u64 = 30;
const HIGH_PERFORMANCE_MEEK_IDLE_CONNECTION_TIMEOUT_SECONDS: u64 = 60;
const LOW_MEMORY_VLESS_MUX_OWNER_LIMIT: usize = 8;
const BALANCED_VLESS_MUX_OWNER_LIMIT: usize = 32;
const HIGH_PERFORMANCE_VLESS_MUX_OWNER_LIMIT: usize = 128;
const LOW_MEMORY_VLESS_MUX_PHYSICALS_PER_OWNER: usize = 2;
const BALANCED_VLESS_MUX_PHYSICALS_PER_OWNER: usize = 4;
const HIGH_PERFORMANCE_VLESS_MUX_PHYSICALS_PER_OWNER: usize = 8;
const LOW_MEMORY_VLESS_MUX_LOGICALS_PER_PHYSICAL: usize = 16;
const BALANCED_VLESS_MUX_LOGICALS_PER_PHYSICAL: usize = 64;
const HIGH_PERFORMANCE_VLESS_MUX_LOGICALS_PER_PHYSICAL: usize = 128;
const LOW_MEMORY_VLESS_MUX_CUMULATIVE_LOGICALS_PER_PHYSICAL: usize = 1_024;
const BALANCED_VLESS_MUX_CUMULATIVE_LOGICALS_PER_PHYSICAL: usize = 4_096;
const HIGH_PERFORMANCE_VLESS_MUX_CUMULATIVE_LOGICALS_PER_PHYSICAL: usize = 16_384;
const LOW_MEMORY_VLESS_MUX_COMMAND_QUEUE_DEPTH: usize = 64;
const BALANCED_VLESS_MUX_COMMAND_QUEUE_DEPTH: usize = 256;
const HIGH_PERFORMANCE_VLESS_MUX_COMMAND_QUEUE_DEPTH: usize = 1_024;
const LOW_MEMORY_VLESS_MUX_LOGICAL_EVENT_QUEUE_DEPTH: usize = 8;
const BALANCED_VLESS_MUX_LOGICAL_EVENT_QUEUE_DEPTH: usize = 32;
const HIGH_PERFORMANCE_VLESS_MUX_LOGICAL_EVENT_QUEUE_DEPTH: usize = 64;
const LOW_MEMORY_VLESS_MUX_LOGICAL_BUFFER_BYTES: usize = 64 * 1024;
const BALANCED_VLESS_MUX_LOGICAL_BUFFER_BYTES: usize = 128 * 1024;
const HIGH_PERFORMANCE_VLESS_MUX_LOGICAL_BUFFER_BYTES: usize = 256 * 1024;
const LOW_MEMORY_VLESS_MUX_FRAME_BYTES: usize = 8 * 1024;
const BALANCED_VLESS_MUX_FRAME_BYTES: usize = 16 * 1024;
const HIGH_PERFORMANCE_VLESS_MUX_FRAME_BYTES: usize = 32 * 1024;
const LOW_MEMORY_VLESS_MUX_SID_QUARANTINE_LIMIT: usize = 128;
const BALANCED_VLESS_MUX_SID_QUARANTINE_LIMIT: usize = 1_024;
const HIGH_PERFORMANCE_VLESS_MUX_SID_QUARANTINE_LIMIT: usize = 4_096;
const VLESS_MUX_SID_QUARANTINE_TTL_SECONDS: u64 = 10;
const LOW_MEMORY_VLESS_MUX_IDLE_TIMEOUT_SECONDS: u64 = 15;
const BALANCED_VLESS_MUX_IDLE_TIMEOUT_SECONDS: u64 = 30;
const HIGH_PERFORMANCE_VLESS_MUX_IDLE_TIMEOUT_SECONDS: u64 = 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpRelayResourceProfile {
    websocket_control_queue_depth: usize,
    tcp_relay_buffer_bytes: usize,
}

impl TcpRelayResourceProfile {
    pub fn selected() -> Self {
        Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
    }

    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        Self {
            websocket_control_queue_depth: match profile {
                ResidentRuntimeProfile::LowMemory => LOW_MEMORY_WEBSOCKET_CONTROL_QUEUE_DEPTH,
                ResidentRuntimeProfile::Balanced => BALANCED_WEBSOCKET_CONTROL_QUEUE_DEPTH,
                ResidentRuntimeProfile::HighPerformance => {
                    HIGH_PERFORMANCE_WEBSOCKET_CONTROL_QUEUE_DEPTH
                }
            },
            tcp_relay_buffer_bytes: match profile {
                ResidentRuntimeProfile::LowMemory => LOW_MEMORY_TCP_RELAY_BUFFER_BYTES,
                ResidentRuntimeProfile::Balanced => BALANCED_TCP_RELAY_BUFFER_BYTES,
                ResidentRuntimeProfile::HighPerformance => HIGH_PERFORMANCE_TCP_RELAY_BUFFER_BYTES,
            },
        }
    }

    pub const fn websocket_control_queue_depth(self) -> usize {
        self.websocket_control_queue_depth
    }

    pub const fn tcp_relay_buffer_bytes(self) -> usize {
        self.tcp_relay_buffer_bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnyTlsOwnerResourceProfile {
    owner_limit: usize,
    physical_session_limit: usize,
    physical_sessions_per_owner: usize,
    command_queue_depth: usize,
    logical_buffer_bytes: usize,
    idle_session_limit: usize,
    idle_session_timeout: Duration,
    idle_probe_threshold: Duration,
    idle_probe_timeout: Duration,
    sid_quarantine_limit: usize,
    sid_quarantine_ttl: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H2CarrierOwnerResourceProfile {
    owner_limit: usize,
    pending_open_limit: usize,
    stream_receive_window_bytes: u32,
    connection_receive_window_bytes: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MeekTransportResourceProfile {
    response_header_bytes: usize,
    response_body_bytes: usize,
    owner_limit: usize,
    physical_connection_limit: usize,
    idle_connection_limit: usize,
    idle_connection_timeout: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessMuxOwnerResourceProfile {
    owner_limit: usize,
    physical_connections_per_owner: usize,
    logical_streams_per_physical: usize,
    cumulative_logical_streams_per_physical: usize,
    command_queue_depth: usize,
    logical_event_queue_depth: usize,
    logical_buffer_bytes: usize,
    frame_bytes: usize,
    sid_quarantine_limit: usize,
    sid_quarantine_ttl: Duration,
    idle_timeout: Duration,
}

impl VlessMuxOwnerResourceProfile {
    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        match profile {
            ResidentRuntimeProfile::LowMemory => Self {
                owner_limit: LOW_MEMORY_VLESS_MUX_OWNER_LIMIT,
                physical_connections_per_owner: LOW_MEMORY_VLESS_MUX_PHYSICALS_PER_OWNER,
                logical_streams_per_physical: LOW_MEMORY_VLESS_MUX_LOGICALS_PER_PHYSICAL,
                cumulative_logical_streams_per_physical:
                    LOW_MEMORY_VLESS_MUX_CUMULATIVE_LOGICALS_PER_PHYSICAL,
                command_queue_depth: LOW_MEMORY_VLESS_MUX_COMMAND_QUEUE_DEPTH,
                logical_event_queue_depth: LOW_MEMORY_VLESS_MUX_LOGICAL_EVENT_QUEUE_DEPTH,
                logical_buffer_bytes: LOW_MEMORY_VLESS_MUX_LOGICAL_BUFFER_BYTES,
                frame_bytes: LOW_MEMORY_VLESS_MUX_FRAME_BYTES,
                sid_quarantine_limit: LOW_MEMORY_VLESS_MUX_SID_QUARANTINE_LIMIT,
                sid_quarantine_ttl: Duration::from_secs(VLESS_MUX_SID_QUARANTINE_TTL_SECONDS),
                idle_timeout: Duration::from_secs(LOW_MEMORY_VLESS_MUX_IDLE_TIMEOUT_SECONDS),
            },
            ResidentRuntimeProfile::Balanced => Self {
                owner_limit: BALANCED_VLESS_MUX_OWNER_LIMIT,
                physical_connections_per_owner: BALANCED_VLESS_MUX_PHYSICALS_PER_OWNER,
                logical_streams_per_physical: BALANCED_VLESS_MUX_LOGICALS_PER_PHYSICAL,
                cumulative_logical_streams_per_physical:
                    BALANCED_VLESS_MUX_CUMULATIVE_LOGICALS_PER_PHYSICAL,
                command_queue_depth: BALANCED_VLESS_MUX_COMMAND_QUEUE_DEPTH,
                logical_event_queue_depth: BALANCED_VLESS_MUX_LOGICAL_EVENT_QUEUE_DEPTH,
                logical_buffer_bytes: BALANCED_VLESS_MUX_LOGICAL_BUFFER_BYTES,
                frame_bytes: BALANCED_VLESS_MUX_FRAME_BYTES,
                sid_quarantine_limit: BALANCED_VLESS_MUX_SID_QUARANTINE_LIMIT,
                sid_quarantine_ttl: Duration::from_secs(VLESS_MUX_SID_QUARANTINE_TTL_SECONDS),
                idle_timeout: Duration::from_secs(BALANCED_VLESS_MUX_IDLE_TIMEOUT_SECONDS),
            },
            ResidentRuntimeProfile::HighPerformance => Self {
                owner_limit: HIGH_PERFORMANCE_VLESS_MUX_OWNER_LIMIT,
                physical_connections_per_owner: HIGH_PERFORMANCE_VLESS_MUX_PHYSICALS_PER_OWNER,
                logical_streams_per_physical: HIGH_PERFORMANCE_VLESS_MUX_LOGICALS_PER_PHYSICAL,
                cumulative_logical_streams_per_physical:
                    HIGH_PERFORMANCE_VLESS_MUX_CUMULATIVE_LOGICALS_PER_PHYSICAL,
                command_queue_depth: HIGH_PERFORMANCE_VLESS_MUX_COMMAND_QUEUE_DEPTH,
                logical_event_queue_depth: HIGH_PERFORMANCE_VLESS_MUX_LOGICAL_EVENT_QUEUE_DEPTH,
                logical_buffer_bytes: HIGH_PERFORMANCE_VLESS_MUX_LOGICAL_BUFFER_BYTES,
                frame_bytes: HIGH_PERFORMANCE_VLESS_MUX_FRAME_BYTES,
                sid_quarantine_limit: HIGH_PERFORMANCE_VLESS_MUX_SID_QUARANTINE_LIMIT,
                sid_quarantine_ttl: Duration::from_secs(VLESS_MUX_SID_QUARANTINE_TTL_SECONDS),
                idle_timeout: Duration::from_secs(HIGH_PERFORMANCE_VLESS_MUX_IDLE_TIMEOUT_SECONDS),
            },
        }
    }

    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<VlessMuxOwnerResourceProfile> =
            std::sync::OnceLock::new();
        *SELECTED.get_or_init(|| {
            Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
        })
    }

    pub const fn owner_limit(self) -> usize {
        self.owner_limit
    }

    pub const fn physical_connection_limit(self) -> usize {
        self.owner_limit
            .saturating_mul(self.physical_connections_per_owner)
    }

    pub const fn physical_connections_per_owner(self) -> usize {
        self.physical_connections_per_owner
    }

    pub const fn logical_streams_per_physical(self) -> usize {
        self.logical_streams_per_physical
    }

    pub const fn cumulative_logical_streams_per_physical(self) -> usize {
        self.cumulative_logical_streams_per_physical
    }

    pub const fn command_queue_depth(self) -> usize {
        self.command_queue_depth
    }

    pub const fn logical_event_queue_depth(self) -> usize {
        self.logical_event_queue_depth
    }

    pub const fn logical_buffer_bytes(self) -> usize {
        self.logical_buffer_bytes
    }

    pub const fn frame_bytes(self) -> usize {
        self.frame_bytes
    }

    pub const fn sid_quarantine_limit(self) -> usize {
        self.sid_quarantine_limit
    }

    pub const fn sid_quarantine_ttl(self) -> Duration {
        self.sid_quarantine_ttl
    }

    pub const fn idle_timeout(self) -> Duration {
        self.idle_timeout
    }

    pub fn idle_janitor_interval(self) -> Duration {
        self.idle_timeout / 2
    }

    #[cfg(any(test, feature = "test-support"))]
    pub const fn with_limits_for_test(
        mut self,
        owner_limit: usize,
        physical_connections_per_owner: usize,
        logical_streams_per_physical: usize,
        cumulative_logical_streams_per_physical: usize,
        idle_timeout: Duration,
    ) -> Self {
        self.owner_limit = owner_limit;
        self.physical_connections_per_owner = physical_connections_per_owner;
        self.logical_streams_per_physical = logical_streams_per_physical;
        self.cumulative_logical_streams_per_physical = cumulative_logical_streams_per_physical;
        self.idle_timeout = idle_timeout;
        self
    }
}

impl MeekTransportResourceProfile {
    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        match profile {
            ResidentRuntimeProfile::LowMemory => Self {
                response_header_bytes: LOW_MEMORY_MEEK_RESPONSE_HEADER_BYTES,
                response_body_bytes: LOW_MEMORY_MEEK_RESPONSE_BODY_BYTES,
                owner_limit: LOW_MEMORY_MEEK_OWNER_LIMIT,
                physical_connection_limit: LOW_MEMORY_TCP_CONNECTION_LIMIT,
                idle_connection_limit: LOW_MEMORY_MEEK_IDLE_CONNECTION_LIMIT,
                idle_connection_timeout: Duration::from_secs(
                    LOW_MEMORY_MEEK_IDLE_CONNECTION_TIMEOUT_SECONDS,
                ),
            },
            ResidentRuntimeProfile::Balanced => Self {
                response_header_bytes: BALANCED_MEEK_RESPONSE_HEADER_BYTES,
                response_body_bytes: BALANCED_MEEK_RESPONSE_BODY_BYTES,
                owner_limit: BALANCED_MEEK_OWNER_LIMIT,
                physical_connection_limit: BALANCED_TCP_CONNECTION_LIMIT,
                idle_connection_limit: BALANCED_MEEK_IDLE_CONNECTION_LIMIT,
                idle_connection_timeout: Duration::from_secs(
                    BALANCED_MEEK_IDLE_CONNECTION_TIMEOUT_SECONDS,
                ),
            },
            ResidentRuntimeProfile::HighPerformance => Self {
                response_header_bytes: HIGH_PERFORMANCE_MEEK_RESPONSE_HEADER_BYTES,
                response_body_bytes: HIGH_PERFORMANCE_MEEK_RESPONSE_BODY_BYTES,
                owner_limit: HIGH_PERFORMANCE_MEEK_OWNER_LIMIT,
                physical_connection_limit: HIGH_PERFORMANCE_TCP_CONNECTION_LIMIT,
                idle_connection_limit: HIGH_PERFORMANCE_MEEK_IDLE_CONNECTION_LIMIT,
                idle_connection_timeout: Duration::from_secs(
                    HIGH_PERFORMANCE_MEEK_IDLE_CONNECTION_TIMEOUT_SECONDS,
                ),
            },
        }
    }

    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<MeekTransportResourceProfile> =
            std::sync::OnceLock::new();
        *SELECTED.get_or_init(|| {
            Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
        })
    }

    pub const fn response_header_bytes(self) -> usize {
        self.response_header_bytes
    }

    pub const fn response_body_bytes(self) -> usize {
        self.response_body_bytes
    }

    pub const fn response_wire_bytes(self) -> usize {
        self.response_header_bytes
            .saturating_add(self.response_body_bytes)
    }

    pub const fn owner_limit(self) -> usize {
        self.owner_limit
    }

    pub const fn physical_connection_limit(self) -> usize {
        self.physical_connection_limit
    }

    pub const fn physical_connections_per_owner(self) -> usize {
        self.physical_connection_limit / self.owner_limit
    }

    pub const fn idle_connection_limit(self) -> usize {
        self.idle_connection_limit
    }

    pub const fn idle_connection_timeout(self) -> Duration {
        self.idle_connection_timeout
    }

    pub fn idle_janitor_interval(self) -> Duration {
        self.idle_connection_timeout / 2
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_transport_limits_for_test(
        mut self,
        owner_limit: usize,
        physical_connection_limit: usize,
        idle_connection_limit: usize,
        idle_connection_timeout: Duration,
    ) -> Self {
        self.owner_limit = owner_limit.max(1);
        self.physical_connection_limit = physical_connection_limit.max(self.owner_limit);
        self.idle_connection_limit = idle_connection_limit;
        self.idle_connection_timeout = idle_connection_timeout;
        self
    }
}

impl H2CarrierOwnerResourceProfile {
    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        let (
            owner_limit,
            pending_open_limit,
            stream_receive_window_bytes,
            connection_receive_window_bytes,
        ) = match profile {
            ResidentRuntimeProfile::LowMemory => (
                LOW_MEMORY_H2_CARRIER_OWNER_LIMIT,
                LOW_MEMORY_H2_PENDING_OPEN_LIMIT,
                LOW_MEMORY_H2_STREAM_RECEIVE_WINDOW_BYTES,
                LOW_MEMORY_H2_CONNECTION_RECEIVE_WINDOW_BYTES,
            ),
            ResidentRuntimeProfile::Balanced => (
                BALANCED_H2_CARRIER_OWNER_LIMIT,
                BALANCED_H2_PENDING_OPEN_LIMIT,
                BALANCED_H2_STREAM_RECEIVE_WINDOW_BYTES,
                BALANCED_H2_CONNECTION_RECEIVE_WINDOW_BYTES,
            ),
            ResidentRuntimeProfile::HighPerformance => (
                HIGH_PERFORMANCE_H2_CARRIER_OWNER_LIMIT,
                HIGH_PERFORMANCE_H2_PENDING_OPEN_LIMIT,
                HIGH_PERFORMANCE_H2_STREAM_RECEIVE_WINDOW_BYTES,
                HIGH_PERFORMANCE_H2_CONNECTION_RECEIVE_WINDOW_BYTES,
            ),
        };
        Self {
            owner_limit,
            pending_open_limit,
            stream_receive_window_bytes,
            connection_receive_window_bytes,
        }
    }

    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<H2CarrierOwnerResourceProfile> =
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

    pub const fn physical_connection_limit(self) -> usize {
        self.owner_limit
    }

    pub const fn pending_open_limit(self) -> usize {
        self.pending_open_limit
    }

    pub const fn stream_receive_window_bytes(self) -> u32 {
        self.stream_receive_window_bytes
    }

    pub const fn connection_receive_window_bytes(self) -> u32 {
        self.connection_receive_window_bytes
    }
}

impl AnyTlsOwnerResourceProfile {
    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        match profile {
            ResidentRuntimeProfile::LowMemory => Self::new(
                LOW_MEMORY_ANYTLS_OWNER_LIMIT,
                LOW_MEMORY_TCP_CONNECTION_LIMIT + LOW_MEMORY_UDP_SESSION_SOFT_WATERMARK,
                LOW_MEMORY_ANYTLS_COMMAND_QUEUE_DEPTH,
                LOW_MEMORY_ANYTLS_LOGICAL_BUFFER_BYTES,
                LOW_MEMORY_ANYTLS_SID_QUARANTINE_LIMIT,
            ),
            ResidentRuntimeProfile::Balanced => Self::new(
                BALANCED_ANYTLS_OWNER_LIMIT,
                BALANCED_TCP_CONNECTION_LIMIT + BALANCED_UDP_SESSION_SOFT_WATERMARK,
                BALANCED_ANYTLS_COMMAND_QUEUE_DEPTH,
                BALANCED_ANYTLS_LOGICAL_BUFFER_BYTES,
                BALANCED_ANYTLS_SID_QUARANTINE_LIMIT,
            ),
            ResidentRuntimeProfile::HighPerformance => Self::new(
                HIGH_PERFORMANCE_ANYTLS_OWNER_LIMIT,
                HIGH_PERFORMANCE_TCP_CONNECTION_LIMIT + HIGH_PERFORMANCE_UDP_SESSION_SOFT_WATERMARK,
                HIGH_PERFORMANCE_ANYTLS_COMMAND_QUEUE_DEPTH,
                HIGH_PERFORMANCE_ANYTLS_LOGICAL_BUFFER_BYTES,
                HIGH_PERFORMANCE_ANYTLS_SID_QUARANTINE_LIMIT,
            ),
        }
    }

    const fn new(
        owner_limit: usize,
        physical_session_limit: usize,
        command_queue_depth: usize,
        logical_buffer_bytes: usize,
        sid_quarantine_limit: usize,
    ) -> Self {
        Self {
            owner_limit,
            physical_session_limit,
            physical_sessions_per_owner: physical_session_limit,
            command_queue_depth,
            logical_buffer_bytes,
            idle_session_limit: ANYTLS_IDLE_SESSION_LIMIT,
            idle_session_timeout: Duration::from_secs(ANYTLS_IDLE_SESSION_TIMEOUT_SECONDS),
            idle_probe_threshold: Duration::from_secs(ANYTLS_IDLE_SESSION_PROBE_THRESHOLD_SECONDS),
            idle_probe_timeout: Duration::from_secs(ANYTLS_IDLE_SESSION_PROBE_TIMEOUT_SECONDS),
            sid_quarantine_limit,
            sid_quarantine_ttl: Duration::from_secs(ANYTLS_SID_QUARANTINE_TTL_SECONDS),
        }
    }

    pub fn selected() -> Self {
        static SELECTED: std::sync::OnceLock<AnyTlsOwnerResourceProfile> =
            std::sync::OnceLock::new();
        *SELECTED.get_or_init(|| {
            Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
        })
    }

    pub const fn owner_limit(self) -> usize {
        self.owner_limit
    }
    pub const fn physical_session_limit(self) -> usize {
        self.physical_session_limit
    }
    pub const fn physical_sessions_per_owner(self) -> usize {
        self.physical_sessions_per_owner
    }
    pub const fn command_queue_depth(self) -> usize {
        self.command_queue_depth
    }
    pub const fn physical_control_queue_depth(self) -> usize {
        ANYTLS_PHYSICAL_CONTROL_QUEUE_DEPTH
    }
    pub const fn logical_buffer_bytes(self) -> usize {
        self.logical_buffer_bytes
    }
    pub const fn idle_session_limit(self) -> usize {
        self.idle_session_limit
    }
    pub const fn idle_session_timeout(self) -> Duration {
        self.idle_session_timeout
    }
    pub const fn idle_probe_threshold(self) -> Duration {
        self.idle_probe_threshold
    }
    pub const fn idle_probe_timeout(self) -> Duration {
        self.idle_probe_timeout
    }
    pub const fn sid_quarantine_limit(self) -> usize {
        self.sid_quarantine_limit
    }
    pub const fn sid_quarantine_ttl(self) -> Duration {
        self.sid_quarantine_ttl
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_idle_policy_for_test(
        mut self,
        idle_session_timeout: Duration,
        idle_probe_threshold: Duration,
        idle_probe_timeout: Duration,
    ) -> Self {
        self.idle_session_timeout = idle_session_timeout;
        self.idle_probe_threshold = idle_probe_threshold;
        self.idle_probe_timeout = idle_probe_timeout;
        self
    }
}
