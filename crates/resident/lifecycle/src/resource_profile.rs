use super::*;

mod auto;
mod contract;
mod dns;
mod fd;
mod quic;
mod selection;
mod stream;
#[cfg(test)]
#[path = "../tests/unit/resource_profile.rs"]
mod tests;

use self::auto::*;
pub use self::dns::{ResidentDnsResourceProfile, ResidentDnsTcpUdpHedgeProfile};
pub use self::quic::{
    Hysteria2OwnerResourceProfile, JuicityOwnerResourceProfile, QuicCandidateRaceResourceProfile,
    QuicUdpDatagramResourceProfile, TuicOwnerResourceProfile,
};
pub use self::stream::{
    AnyTlsOwnerResourceProfile, H2CarrierOwnerResourceProfile, MeekTransportResourceProfile,
    TcpRelayResourceProfile, VlessMuxOwnerResourceProfile,
};
pub use contract::resident_runtime_profile_contract;
pub use fd::{fd_headroom, prepare_resident_fd_table};
pub use selection::{
    activate_daed_runtime_profile, daed_configured_runtime_profile, with_prepared_runtime_profile,
};

pub const RESIDENT_RUNTIME_PROFILE_ENV: &str = "RESIDENT_RUNTIME_PROFILE";
const RESIDENT_RUNTIME_PROFILE_LOW_MEMORY: &str = "low-memory";
const RESIDENT_RUNTIME_PROFILE_BALANCED: &str = "balanced";
const RESIDENT_RUNTIME_PROFILE_HIGH_PERFORMANCE: &str = "high-performance";

const LOW_MEMORY_TCP_RUNTIME_WORKERS_MAX: usize = 2;
const BALANCED_TCP_RUNTIME_WORKERS_MAX: usize = 4;
const HIGH_PERFORMANCE_TCP_RUNTIME_WORKERS_MAX: usize = 8;
const LOW_MEMORY_TCP_CONNECTION_LIMIT: usize = 512;
const BALANCED_TCP_CONNECTION_LIMIT: usize = 4_096;
const HIGH_PERFORMANCE_TCP_CONNECTION_LIMIT: usize = 8_192;
const LOW_MEMORY_UDP_SESSION_SOFT_WATERMARK: usize = 256;
const BALANCED_UDP_SESSION_SOFT_WATERMARK: usize = 1_024;
const HIGH_PERFORMANCE_UDP_SESSION_SOFT_WATERMARK: usize = 2_048;
const LOW_MEMORY_UDP_SESSION_QUEUE_DEPTH: usize = 32;
const BALANCED_UDP_SESSION_QUEUE_DEPTH: usize = 128;
const HIGH_PERFORMANCE_UDP_SESSION_QUEUE_DEPTH: usize = 256;
const LOW_MEMORY_UDP_RUNTIME_SHARDS_MAX: usize = 2;
const BALANCED_UDP_RUNTIME_SHARDS_MAX: usize = 4;
const HIGH_PERFORMANCE_UDP_RUNTIME_SHARDS_MAX: usize = 8;
const LOW_MEMORY_UDP_DISPATCH_QUEUE_DEPTH: usize = 256;
const BALANCED_UDP_DISPATCH_QUEUE_DEPTH: usize = 512;
const HIGH_PERFORMANCE_UDP_DISPATCH_QUEUE_DEPTH: usize = 2_048;
const LOW_MEMORY_UDP_SESSION_IDLE_SECONDS: u64 = 60;
const BALANCED_UDP_SESSION_IDLE_SECONDS: u64 = 120;
const HIGH_PERFORMANCE_UDP_SESSION_IDLE_SECONDS: u64 = 300;
const PROXY_UDP_SESSION_IDLE_SECONDS_MIN: u64 = 120;
pub const RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX: Duration =
    Duration::from_secs(HIGH_PERFORMANCE_UDP_SESSION_IDLE_SECONDS);
const LOW_MEMORY_UDP_REPLY_SOCKET_IDLE_SECONDS: u64 = 60;
const BALANCED_UDP_REPLY_SOCKET_IDLE_SECONDS: u64 = 180;
const HIGH_PERFORMANCE_UDP_REPLY_SOCKET_IDLE_SECONDS: u64 = 300;
const LOW_MEMORY_UDP_DIRECT_RESPONSE_BUFFER_IDLE_SECONDS: u64 = 15;
const BALANCED_UDP_DIRECT_RESPONSE_BUFFER_IDLE_SECONDS: u64 = 30;
const HIGH_PERFORMANCE_UDP_DIRECT_RESPONSE_BUFFER_IDLE_SECONDS: u64 = 60;
const LOW_MEMORY_UDP_QUEUED_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
const BALANCED_UDP_QUEUED_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;
const HIGH_PERFORMANCE_UDP_QUEUED_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;
const LOW_MEMORY_QUIC_ENDPOINT_LIMIT: usize = 8;
const BALANCED_QUIC_ENDPOINT_LIMIT: usize = 32;
const HIGH_PERFORMANCE_QUIC_ENDPOINT_LIMIT: usize = 128;
const LOW_MEMORY_QUIC_ENDPOINT_CHARGED_BYTES: usize = 16 * 1024 * 1024;
const BALANCED_QUIC_ENDPOINT_CHARGED_BYTES: usize = 64 * 1024 * 1024;
const HIGH_PERFORMANCE_QUIC_ENDPOINT_CHARGED_BYTES: usize = 256 * 1024 * 1024;
const LOW_MEMORY_DNS_FAST_PATH_CONCURRENCY: usize = 64;
const BALANCED_DNS_FAST_PATH_CONCURRENCY: usize = 512;
const HIGH_PERFORMANCE_DNS_FAST_PATH_CONCURRENCY: usize = 1_024;
const LOW_MEMORY_DNS_FAST_PATH_QUEUE_DEPTH: usize = 128;
const BALANCED_DNS_FAST_PATH_QUEUE_DEPTH: usize = 1_024;
const HIGH_PERFORMANCE_DNS_FAST_PATH_QUEUE_DEPTH: usize = 4_096;
const LOW_MEMORY_DNS_UDP_FORWARDER_QUEUE_DEPTH: usize = 256;
const BALANCED_DNS_UDP_FORWARDER_QUEUE_DEPTH: usize = 1_024;
const HIGH_PERFORMANCE_DNS_UDP_FORWARDER_QUEUE_DEPTH: usize = 4_096;
const LOW_MEMORY_DNS_UDP_FORWARDER_PENDING_LIMIT: usize = 256;
const BALANCED_DNS_UDP_FORWARDER_PENDING_LIMIT: usize = 1_024;
const HIGH_PERFORMANCE_DNS_UDP_FORWARDER_PENDING_LIMIT: usize = 4_096;
const LOW_MEMORY_DNS_UDP_FORWARDER_INFLIGHT_WINDOW: usize = 32;
const BALANCED_DNS_UDP_FORWARDER_INFLIGHT_WINDOW: usize = 64;
const HIGH_PERFORMANCE_DNS_UDP_FORWARDER_INFLIGHT_WINDOW: usize = 256;
const LOW_MEMORY_DNS_UDP_FORWARDER_ATTEMPTS: usize = 2;
const BALANCED_DNS_UDP_FORWARDER_ATTEMPTS: usize = 3;
const HIGH_PERFORMANCE_DNS_UDP_FORWARDER_ATTEMPTS: usize = 3;
const LOW_MEMORY_DNS_UDP_SHARD_IDLE_SECONDS: u64 = 15;
const BALANCED_DNS_UDP_SHARD_IDLE_SECONDS: u64 = 30;
const HIGH_PERFORMANCE_DNS_UDP_SHARD_IDLE_SECONDS: u64 = 60;
const LOW_MEMORY_DNS_PROXY_UDP_ACTORS: usize = 2;
const BALANCED_DNS_PROXY_UDP_ACTORS: usize = 8;
const HIGH_PERFORMANCE_DNS_PROXY_UDP_ACTORS: usize = 16;
const LOW_MEMORY_DATAPATH_POSTFLIGHT_INTERVAL_SECONDS: u64 = 60;
const BALANCED_DATAPATH_POSTFLIGHT_INTERVAL_SECONDS: u64 = 30;
const HIGH_PERFORMANCE_DATAPATH_POSTFLIGHT_INTERVAL_SECONDS: u64 = 15;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentRuntimeProfile {
    LowMemory,
    Balanced,
    HighPerformance,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentRuntimeProfileSelection {
    pub profile: ResidentRuntimeProfile,
    source: &'static str,
    capacity_source: Option<&'static str>,
    effective_memory_bytes: Option<u64>,
    host_memory_bytes: Option<u64>,
    cgroup_limit_bytes: Option<u64>,
    invalid_value: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectiveProcessMemoryCapacity {
    bytes: u64,
    source: &'static str,
}

impl EffectiveProcessMemoryCapacity {
    pub const fn new(bytes: u64, source: &'static str) -> Self {
        Self { bytes, source }
    }

    pub const fn bytes(self) -> u64 {
        self.bytes
    }

    pub const fn source(self) -> &'static str {
        self.source
    }
}

impl ResidentRuntimeProfile {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" | "low_memory" | RESIDENT_RUNTIME_PROFILE_LOW_MEMORY => Some(Self::LowMemory),
            "standard" | "balance" | RESIDENT_RUNTIME_PROFILE_BALANCED => Some(Self::Balanced),
            "high" | "high_performance" | RESIDENT_RUNTIME_PROFILE_HIGH_PERFORMANCE => {
                Some(Self::HighPerformance)
            }
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::LowMemory => RESIDENT_RUNTIME_PROFILE_LOW_MEMORY,
            Self::Balanced => RESIDENT_RUNTIME_PROFILE_BALANCED,
            Self::HighPerformance => RESIDENT_RUNTIME_PROFILE_HIGH_PERFORMANCE,
        }
    }

    pub const fn udp_syscall_batch_limit(self) -> usize {
        match self {
            Self::LowMemory => 8,
            Self::Balanced => 16,
            Self::HighPerformance => 32,
        }
    }

    pub fn tcp_runtime_workers_default(self, available_parallelism: usize) -> usize {
        available_parallelism
            .max(1)
            .min(self.tcp_runtime_workers_max())
    }

    fn tcp_runtime_workers_max(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_TCP_RUNTIME_WORKERS_MAX,
            Self::Balanced => BALANCED_TCP_RUNTIME_WORKERS_MAX,
            Self::HighPerformance => HIGH_PERFORMANCE_TCP_RUNTIME_WORKERS_MAX,
        }
    }

    pub fn tcp_connection_limit_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_TCP_CONNECTION_LIMIT,
            Self::Balanced => BALANCED_TCP_CONNECTION_LIMIT,
            Self::HighPerformance => HIGH_PERFORMANCE_TCP_CONNECTION_LIMIT,
        }
    }

    pub fn udp_session_soft_watermark_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_UDP_SESSION_SOFT_WATERMARK,
            Self::Balanced => BALANCED_UDP_SESSION_SOFT_WATERMARK,
            Self::HighPerformance => HIGH_PERFORMANCE_UDP_SESSION_SOFT_WATERMARK,
        }
    }

    pub fn udp_session_queue_depth_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_UDP_SESSION_QUEUE_DEPTH,
            Self::Balanced => BALANCED_UDP_SESSION_QUEUE_DEPTH,
            Self::HighPerformance => HIGH_PERFORMANCE_UDP_SESSION_QUEUE_DEPTH,
        }
    }

    pub fn udp_runtime_shards_default(self, available_parallelism: usize) -> usize {
        available_parallelism
            .max(1)
            .min(self.udp_runtime_shards_max())
    }

    fn udp_runtime_shards_max(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_UDP_RUNTIME_SHARDS_MAX,
            Self::Balanced => BALANCED_UDP_RUNTIME_SHARDS_MAX,
            Self::HighPerformance => HIGH_PERFORMANCE_UDP_RUNTIME_SHARDS_MAX,
        }
    }

    pub fn udp_dispatch_queue_depth_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_UDP_DISPATCH_QUEUE_DEPTH,
            Self::Balanced => BALANCED_UDP_DISPATCH_QUEUE_DEPTH,
            Self::HighPerformance => HIGH_PERFORMANCE_UDP_DISPATCH_QUEUE_DEPTH,
        }
    }

    pub const fn udp_session_resource_budget_bytes(self) -> usize {
        match self {
            Self::LowMemory => 32 * 1024 * 1024,
            Self::Balanced => 128 * 1024 * 1024,
            Self::HighPerformance => 512 * 1024 * 1024,
        }
    }

    pub const fn udp_session_idle_timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::LowMemory => LOW_MEMORY_UDP_SESSION_IDLE_SECONDS,
            Self::Balanced => BALANCED_UDP_SESSION_IDLE_SECONDS,
            Self::HighPerformance => HIGH_PERFORMANCE_UDP_SESSION_IDLE_SECONDS,
        })
    }

    pub fn udp_proxy_session_idle_timeout(self) -> Duration {
        self.udp_session_idle_timeout()
            .max(Duration::from_secs(PROXY_UDP_SESSION_IDLE_SECONDS_MIN))
    }

    pub fn udp_reply_socket_idle_timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::LowMemory => LOW_MEMORY_UDP_REPLY_SOCKET_IDLE_SECONDS,
            Self::Balanced => BALANCED_UDP_REPLY_SOCKET_IDLE_SECONDS,
            Self::HighPerformance => HIGH_PERFORMANCE_UDP_REPLY_SOCKET_IDLE_SECONDS,
        })
    }

    pub fn udp_direct_response_buffer_idle_timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::LowMemory => LOW_MEMORY_UDP_DIRECT_RESPONSE_BUFFER_IDLE_SECONDS,
            Self::Balanced => BALANCED_UDP_DIRECT_RESPONSE_BUFFER_IDLE_SECONDS,
            Self::HighPerformance => HIGH_PERFORMANCE_UDP_DIRECT_RESPONSE_BUFFER_IDLE_SECONDS,
        })
    }

    pub fn udp_queued_payload_bytes_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_UDP_QUEUED_PAYLOAD_BYTES,
            Self::Balanced => BALANCED_UDP_QUEUED_PAYLOAD_BYTES,
            Self::HighPerformance => HIGH_PERFORMANCE_UDP_QUEUED_PAYLOAD_BYTES,
        }
    }

    pub fn quic_endpoint_limit_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_QUIC_ENDPOINT_LIMIT,
            Self::Balanced => BALANCED_QUIC_ENDPOINT_LIMIT,
            Self::HighPerformance => HIGH_PERFORMANCE_QUIC_ENDPOINT_LIMIT,
        }
    }

    pub fn quic_endpoint_charged_bytes_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_QUIC_ENDPOINT_CHARGED_BYTES,
            Self::Balanced => BALANCED_QUIC_ENDPOINT_CHARGED_BYTES,
            Self::HighPerformance => HIGH_PERFORMANCE_QUIC_ENDPOINT_CHARGED_BYTES,
        }
    }

    pub fn dns_fast_path_concurrency_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_DNS_FAST_PATH_CONCURRENCY,
            Self::Balanced => BALANCED_DNS_FAST_PATH_CONCURRENCY,
            Self::HighPerformance => HIGH_PERFORMANCE_DNS_FAST_PATH_CONCURRENCY,
        }
    }

    pub fn dns_fast_path_queue_depth_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_DNS_FAST_PATH_QUEUE_DEPTH,
            Self::Balanced => BALANCED_DNS_FAST_PATH_QUEUE_DEPTH,
            Self::HighPerformance => HIGH_PERFORMANCE_DNS_FAST_PATH_QUEUE_DEPTH,
        }
    }

    pub fn dns_udp_forwarder_queue_depth_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_DNS_UDP_FORWARDER_QUEUE_DEPTH,
            Self::Balanced => BALANCED_DNS_UDP_FORWARDER_QUEUE_DEPTH,
            Self::HighPerformance => HIGH_PERFORMANCE_DNS_UDP_FORWARDER_QUEUE_DEPTH,
        }
    }

    pub fn dns_udp_forwarder_pending_limit_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_DNS_UDP_FORWARDER_PENDING_LIMIT,
            Self::Balanced => BALANCED_DNS_UDP_FORWARDER_PENDING_LIMIT,
            Self::HighPerformance => HIGH_PERFORMANCE_DNS_UDP_FORWARDER_PENDING_LIMIT,
        }
    }

    pub fn dns_udp_forwarder_inflight_window_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_DNS_UDP_FORWARDER_INFLIGHT_WINDOW,
            Self::Balanced => BALANCED_DNS_UDP_FORWARDER_INFLIGHT_WINDOW,
            Self::HighPerformance => HIGH_PERFORMANCE_DNS_UDP_FORWARDER_INFLIGHT_WINDOW,
        }
    }

    pub fn dns_udp_forwarder_attempts_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_DNS_UDP_FORWARDER_ATTEMPTS,
            Self::Balanced => BALANCED_DNS_UDP_FORWARDER_ATTEMPTS,
            Self::HighPerformance => HIGH_PERFORMANCE_DNS_UDP_FORWARDER_ATTEMPTS,
        }
    }

    pub fn dns_udp_shard_idle_timeout(self) -> Duration {
        Duration::from_secs(match self {
            Self::LowMemory => LOW_MEMORY_DNS_UDP_SHARD_IDLE_SECONDS,
            Self::Balanced => BALANCED_DNS_UDP_SHARD_IDLE_SECONDS,
            Self::HighPerformance => HIGH_PERFORMANCE_DNS_UDP_SHARD_IDLE_SECONDS,
        })
    }

    pub fn dns_proxy_udp_actors_default(self) -> usize {
        match self {
            Self::LowMemory => LOW_MEMORY_DNS_PROXY_UDP_ACTORS,
            Self::Balanced => BALANCED_DNS_PROXY_UDP_ACTORS,
            Self::HighPerformance => HIGH_PERFORMANCE_DNS_PROXY_UDP_ACTORS,
        }
    }

    pub fn datapath_postflight_interval_seconds_default(self) -> u64 {
        match self {
            Self::LowMemory => LOW_MEMORY_DATAPATH_POSTFLIGHT_INTERVAL_SECONDS,
            Self::Balanced => BALANCED_DATAPATH_POSTFLIGHT_INTERVAL_SECONDS,
            Self::HighPerformance => HIGH_PERFORMANCE_DATAPATH_POSTFLIGHT_INTERVAL_SECONDS,
        }
    }
}

impl ResidentRuntimeProfileSelection {
    fn configured(profile: ResidentRuntimeProfile, source: &'static str) -> Self {
        Self {
            profile,
            source,
            capacity_source: None,
            effective_memory_bytes: None,
            host_memory_bytes: None,
            cgroup_limit_bytes: None,
            invalid_value: None,
        }
    }

    pub fn selected() -> Self {
        if let Some(profile) = selection::configured_profile() {
            return Self::configured(profile, "config");
        }
        if let Ok(value) = std::env::var(RESIDENT_RUNTIME_PROFILE_ENV) {
            return select_resident_runtime_profile(Some(&value));
        }
        select_resident_runtime_profile(None)
    }

    pub fn json(&self) -> Value {
        json!({
            "name": self.profile.name(),
            "source": self.source,
            "capacitySource": self.capacity_source,
            "effectiveMemoryBytes": self.effective_memory_bytes.map(|value| value.to_string()),
            "hostMemoryBytes": self.host_memory_bytes.map(|value| value.to_string()),
            "cgroupLimitBytes": self.cgroup_limit_bytes.map(|value| value.to_string()),
            "env": RESIDENT_RUNTIME_PROFILE_ENV,
            "invalidValue": self.invalid_value,
        })
    }
}

pub fn selected_resident_runtime_profile_name() -> &'static str {
    ResidentRuntimeProfileSelection::selected().profile.name()
}

pub fn effective_process_memory_capacity() -> Option<EffectiveProcessMemoryCapacity> {
    automatic_memory_capacity()
        .map(|(bytes, source)| EffectiveProcessMemoryCapacity::new(bytes, source))
}

pub use auto::{ResidentMemoryHeadroom, TcpAdmissionMemoryPressure};

pub fn resident_datapath_postflight_interval_seconds_default() -> u64 {
    ResidentRuntimeProfileSelection::selected()
        .profile
        .datapath_postflight_interval_seconds_default()
}

fn select_resident_runtime_profile(configured: Option<&str>) -> ResidentRuntimeProfileSelection {
    select_resident_runtime_profile_with_auto(configured, automatic_profile_decision())
}

fn select_resident_runtime_profile_with_auto(
    configured: Option<&str>,
    automatic: AutomaticProfileDecision,
) -> ResidentRuntimeProfileSelection {
    let Some(value) = configured else {
        return automatic.into_selection(None);
    };
    parsed_profile_selection(value, "env", automatic)
}

fn parsed_profile_selection(
    value: &str,
    source: &'static str,
    automatic: AutomaticProfileDecision,
) -> ResidentRuntimeProfileSelection {
    if matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | RESIDENT_RUNTIME_PROFILE_AUTO
    ) {
        return automatic.into_selection(None);
    }
    match ResidentRuntimeProfile::parse(value) {
        Some(profile) => ResidentRuntimeProfileSelection::configured(profile, source),
        None => ResidentRuntimeProfileSelection {
            profile: ResidentRuntimeProfile::Balanced,
            source: "invalid-env-fallback",
            capacity_source: None,
            effective_memory_bytes: None,
            host_memory_bytes: None,
            cgroup_limit_bytes: None,
            invalid_value: Some(value.to_owned()),
        },
    }
}
