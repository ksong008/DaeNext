#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RuntimeMapProfile {
    LowMemory,
    #[default]
    Balanced,
    HighPerformance,
}

// The TCP handoff LRU and UDP hash have equal capacity limits. Socket
// storage follows live sockets and has no max_entries override. UDP
// owns a separate, timer-backed hash. A proxied UDP session can consume
// both a client tuple and a distinct upstream tuple in the direction map.
const fn capacities(
    cookies: u32,
    domains: u32,
    redirects: u32,
    routing_tuples: u32,
) -> [(&'static str, u32); 6] {
    [
        ("cookie_pid_map", cookies),
        ("domain_routing_map", domains),
        ("redirect_track", redirects),
        ("redirect_udp", redirects),
        ("routing_tuples_map", routing_tuples),
        ("udp_conn_state_map", 2 * redirects),
    ]
}

const LOW_MEMORY_CAPACITIES: [(&str, u32); 6] = capacities(8_192, 8_192, 16_384, 16_384);
// Socket owners from both generations can overlap while UDP drains.
const BALANCED_CAPACITIES: [(&str, u32); 6] = capacities(49_152, 32_768, 65_536, 65_536);
const HIGH_PERFORMANCE_CAPACITIES: [(&str, u32); 6] = capacities(65_536, 65_536, 131_072, 131_072);

const LOW_MEMORY_UDP_STATE_IDLE_TIMEOUT_NS: u64 = 60_000_000_000;
const BALANCED_UDP_STATE_IDLE_TIMEOUT_NS: u64 = 120_000_000_000;
const HIGH_PERFORMANCE_UDP_STATE_IDLE_TIMEOUT_NS: u64 = 300_000_000_000;

impl RuntimeMapProfile {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "low" | "low-memory" => Some(Self::LowMemory),
            "balanced" | "standard" => Some(Self::Balanced),
            "high" | "high-performance" => Some(Self::HighPerformance),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::LowMemory => "low-memory",
            Self::Balanced => "balanced",
            Self::HighPerformance => "high-performance",
        }
    }

    pub const fn max_entries_overrides(self) -> &'static [(&'static str, u32)] {
        match self {
            Self::LowMemory => &LOW_MEMORY_CAPACITIES,
            Self::Balanced => &BALANCED_CAPACITIES,
            Self::HighPerformance => &HIGH_PERFORMANCE_CAPACITIES,
        }
    }

    pub const fn udp_state_idle_timeout_ns(self) -> u64 {
        match self {
            Self::LowMemory => LOW_MEMORY_UDP_STATE_IDLE_TIMEOUT_NS,
            Self::Balanced => BALANCED_UDP_STATE_IDLE_TIMEOUT_NS,
            Self::HighPerformance => HIGH_PERFORMANCE_UDP_STATE_IDLE_TIMEOUT_NS,
        }
    }
}
