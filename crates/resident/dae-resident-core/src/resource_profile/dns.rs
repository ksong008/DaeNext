use super::*;

const LOW_MEMORY_DNS_FLIGHT_ENTRY_LIMIT: usize = 1_024;
const BALANCED_DNS_FLIGHT_ENTRY_LIMIT: usize = 4_096;
const HIGH_PERFORMANCE_DNS_FLIGHT_ENTRY_LIMIT: usize = 16_384;
const LOW_MEMORY_DNS_CACHE_ENTRY_LIMIT: usize = 8_192;
const BALANCED_DNS_CACHE_ENTRY_LIMIT: usize = 16_384;
const HIGH_PERFORMANCE_DNS_CACHE_ENTRY_LIMIT: usize = 65_536;
const LOW_MEMORY_DNS_ROUTING_CACHE_ENTRY_LIMIT: usize = 1_024;
const DNS_ROUTING_CACHE_ENTRY_LIMIT: usize = 4_096;
const LOW_MEMORY_DNS_FLIGHT_FOLLOWERS_PER_ENTRY: usize = 512;
const BALANCED_DNS_FLIGHT_FOLLOWERS_PER_ENTRY: usize = 4_096;
const HIGH_PERFORMANCE_DNS_FLIGHT_FOLLOWERS_PER_ENTRY: usize = 16_384;
const LOW_MEMORY_DNS_FLIGHT_RETAINED_BYTES: usize = 8 * 1024 * 1024;
const BALANCED_DNS_FLIGHT_RETAINED_BYTES: usize = 32 * 1024 * 1024;
const HIGH_PERFORMANCE_DNS_FLIGHT_RETAINED_BYTES: usize = 128 * 1024 * 1024;
const DNS_UPSTREAM_CANDIDATE_RACE_WIDTH: usize = 2;
const LOW_MEMORY_DNS_TCP_UDP_HEDGE_INITIAL_MILLISECONDS: u64 = 500;
const LOW_MEMORY_DNS_TCP_UDP_HEDGE_MINIMUM_MILLISECONDS: u64 = 400;
const LOW_MEMORY_DNS_TCP_UDP_HEDGE_MAXIMUM_MILLISECONDS: u64 = 500;
const BALANCED_DNS_TCP_UDP_HEDGE_INITIAL_MILLISECONDS: u64 = 400;
const BALANCED_DNS_TCP_UDP_HEDGE_MINIMUM_MILLISECONDS: u64 = 300;
const BALANCED_DNS_TCP_UDP_HEDGE_MAXIMUM_MILLISECONDS: u64 = 500;
const HIGH_PERFORMANCE_DNS_TCP_UDP_HEDGE_INITIAL_MILLISECONDS: u64 = 300;
const HIGH_PERFORMANCE_DNS_TCP_UDP_HEDGE_MINIMUM_MILLISECONDS: u64 = 300;
const HIGH_PERFORMANCE_DNS_TCP_UDP_HEDGE_MAXIMUM_MILLISECONDS: u64 = 500;
const DNS_TCP_UDP_HEDGE_LEARNING_SAMPLES: u32 = 16;
const LOW_MEMORY_DNS_TARGET_REFRESH_CONCURRENCY: usize = 1;
const BALANCED_DNS_TARGET_REFRESH_CONCURRENCY: usize = 2;
const HIGH_PERFORMANCE_DNS_TARGET_REFRESH_CONCURRENCY: usize = 4;
const LOW_MEMORY_DNS_TARGET_REFRESH_QUEUE_DEPTH: usize = 16;
const BALANCED_DNS_TARGET_REFRESH_QUEUE_DEPTH: usize = 64;
const HIGH_PERFORMANCE_DNS_TARGET_REFRESH_QUEUE_DEPTH: usize = 128;
const LOW_MEMORY_DNS_TCP_CONNECTIONS_PER_ROUTE: usize = 2;
const BALANCED_DNS_TCP_CONNECTIONS_PER_ROUTE: usize = 8;
const HIGH_PERFORMANCE_DNS_TCP_CONNECTIONS_PER_ROUTE: usize = 16;
const LOW_MEMORY_DNS_TCP_REQUESTS_PER_CONNECTION: usize = 64;
const BALANCED_DNS_TCP_REQUESTS_PER_CONNECTION: usize = 256;
const HIGH_PERFORMANCE_DNS_TCP_REQUESTS_PER_CONNECTION: usize = 512;
const LOW_MEMORY_DNS_BIND_UDP_INFLIGHT: usize = 256;
const BALANCED_DNS_BIND_UDP_INFLIGHT: usize = 1_024;
const HIGH_PERFORMANCE_DNS_BIND_UDP_INFLIGHT: usize = 4_096;
const LOW_MEMORY_DNS_BIND_TCP_CONNECTIONS: usize = 64;
const BALANCED_DNS_BIND_TCP_CONNECTIONS: usize = 512;
const HIGH_PERFORMANCE_DNS_BIND_TCP_CONNECTIONS: usize = 1_024;
const DNS_BIND_TCP_LISTEN_BACKLOG_FLOOR: usize = 128;
const LOW_MEMORY_DNS_BIND_TCP_QUERIES: usize = 512;
const BALANCED_DNS_BIND_TCP_QUERIES: usize = 4_096;
const HIGH_PERFORMANCE_DNS_BIND_TCP_QUERIES: usize = 16_384;
const LOW_MEMORY_DNS_BIND_TCP_QUERIES_PER_CONNECTION: usize = 64;
const BALANCED_DNS_BIND_TCP_QUERIES_PER_CONNECTION: usize = 256;
const HIGH_PERFORMANCE_DNS_BIND_TCP_QUERIES_PER_CONNECTION: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentDnsResourceProfile {
    dns_cache_entry_limit: usize,
    dns_routing_cache_entry_limit: usize,
    flight_entry_limit: usize,
    flight_followers_per_entry: usize,
    flight_retained_bytes: usize,
    upstream_candidate_race_width: usize,
    upstream_inflight_limit: usize,
    tcp_udp_hedge: ResidentDnsTcpUdpHedgeProfile,
    target_refresh_concurrency: usize,
    target_refresh_queue_depth: usize,
    tcp_connections_per_route: usize,
    tcp_requests_per_connection: usize,
    bind_udp_inflight: usize,
    bind_tcp_connections: usize,
    bind_tcp_queries: usize,
    bind_tcp_queries_per_connection: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentDnsTcpUdpHedgeProfile {
    initial_delay: Duration,
    minimum_delay: Duration,
    maximum_delay: Duration,
    learning_samples: u32,
}

impl ResidentDnsTcpUdpHedgeProfile {
    const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        let (initial_milliseconds, minimum_milliseconds, maximum_milliseconds) = match profile {
            ResidentRuntimeProfile::LowMemory => (
                LOW_MEMORY_DNS_TCP_UDP_HEDGE_INITIAL_MILLISECONDS,
                LOW_MEMORY_DNS_TCP_UDP_HEDGE_MINIMUM_MILLISECONDS,
                LOW_MEMORY_DNS_TCP_UDP_HEDGE_MAXIMUM_MILLISECONDS,
            ),
            ResidentRuntimeProfile::Balanced => (
                BALANCED_DNS_TCP_UDP_HEDGE_INITIAL_MILLISECONDS,
                BALANCED_DNS_TCP_UDP_HEDGE_MINIMUM_MILLISECONDS,
                BALANCED_DNS_TCP_UDP_HEDGE_MAXIMUM_MILLISECONDS,
            ),
            ResidentRuntimeProfile::HighPerformance => (
                HIGH_PERFORMANCE_DNS_TCP_UDP_HEDGE_INITIAL_MILLISECONDS,
                HIGH_PERFORMANCE_DNS_TCP_UDP_HEDGE_MINIMUM_MILLISECONDS,
                HIGH_PERFORMANCE_DNS_TCP_UDP_HEDGE_MAXIMUM_MILLISECONDS,
            ),
        };
        Self {
            initial_delay: Duration::from_millis(initial_milliseconds),
            minimum_delay: Duration::from_millis(minimum_milliseconds),
            maximum_delay: Duration::from_millis(maximum_milliseconds),
            learning_samples: DNS_TCP_UDP_HEDGE_LEARNING_SAMPLES,
        }
    }

    pub const fn initial_delay(self) -> Duration {
        self.initial_delay
    }

    pub const fn minimum_delay(self) -> Duration {
        self.minimum_delay
    }

    pub const fn maximum_delay(self) -> Duration {
        self.maximum_delay
    }

    pub const fn learning_samples(self) -> u32 {
        self.learning_samples
    }

    fn json(self) -> Value {
        json!({
            "initialMs": self.initial_delay.as_millis(),
            "minimumMs": self.minimum_delay.as_millis(),
            "maximumMs": self.maximum_delay.as_millis(),
            "learningSamples": self.learning_samples,
        })
    }
}

impl ResidentDnsResourceProfile {
    pub fn selected() -> Self {
        Self::from_runtime_profile(ResidentRuntimeProfileSelection::selected().profile)
    }

    pub const fn from_runtime_profile(profile: ResidentRuntimeProfile) -> Self {
        match profile {
            ResidentRuntimeProfile::LowMemory => Self {
                dns_cache_entry_limit: LOW_MEMORY_DNS_CACHE_ENTRY_LIMIT,
                dns_routing_cache_entry_limit: LOW_MEMORY_DNS_ROUTING_CACHE_ENTRY_LIMIT,
                flight_entry_limit: LOW_MEMORY_DNS_FLIGHT_ENTRY_LIMIT,
                flight_followers_per_entry: LOW_MEMORY_DNS_FLIGHT_FOLLOWERS_PER_ENTRY,
                flight_retained_bytes: LOW_MEMORY_DNS_FLIGHT_RETAINED_BYTES,
                upstream_inflight_limit: 128,
                upstream_candidate_race_width: DNS_UPSTREAM_CANDIDATE_RACE_WIDTH,
                tcp_udp_hedge: ResidentDnsTcpUdpHedgeProfile::from_runtime_profile(profile),
                target_refresh_concurrency: LOW_MEMORY_DNS_TARGET_REFRESH_CONCURRENCY,
                target_refresh_queue_depth: LOW_MEMORY_DNS_TARGET_REFRESH_QUEUE_DEPTH,
                tcp_connections_per_route: LOW_MEMORY_DNS_TCP_CONNECTIONS_PER_ROUTE,
                tcp_requests_per_connection: LOW_MEMORY_DNS_TCP_REQUESTS_PER_CONNECTION,
                bind_udp_inflight: LOW_MEMORY_DNS_BIND_UDP_INFLIGHT,
                bind_tcp_connections: LOW_MEMORY_DNS_BIND_TCP_CONNECTIONS,
                bind_tcp_queries: LOW_MEMORY_DNS_BIND_TCP_QUERIES,
                bind_tcp_queries_per_connection: LOW_MEMORY_DNS_BIND_TCP_QUERIES_PER_CONNECTION,
            },
            ResidentRuntimeProfile::Balanced => Self {
                dns_cache_entry_limit: BALANCED_DNS_CACHE_ENTRY_LIMIT,
                dns_routing_cache_entry_limit: DNS_ROUTING_CACHE_ENTRY_LIMIT,
                flight_entry_limit: BALANCED_DNS_FLIGHT_ENTRY_LIMIT,
                flight_followers_per_entry: BALANCED_DNS_FLIGHT_FOLLOWERS_PER_ENTRY,
                flight_retained_bytes: BALANCED_DNS_FLIGHT_RETAINED_BYTES,
                upstream_inflight_limit: 512,
                upstream_candidate_race_width: DNS_UPSTREAM_CANDIDATE_RACE_WIDTH,
                tcp_udp_hedge: ResidentDnsTcpUdpHedgeProfile::from_runtime_profile(profile),
                target_refresh_concurrency: BALANCED_DNS_TARGET_REFRESH_CONCURRENCY,
                target_refresh_queue_depth: BALANCED_DNS_TARGET_REFRESH_QUEUE_DEPTH,
                tcp_connections_per_route: BALANCED_DNS_TCP_CONNECTIONS_PER_ROUTE,
                tcp_requests_per_connection: BALANCED_DNS_TCP_REQUESTS_PER_CONNECTION,
                bind_udp_inflight: BALANCED_DNS_BIND_UDP_INFLIGHT,
                bind_tcp_connections: BALANCED_DNS_BIND_TCP_CONNECTIONS,
                bind_tcp_queries: BALANCED_DNS_BIND_TCP_QUERIES,
                bind_tcp_queries_per_connection: BALANCED_DNS_BIND_TCP_QUERIES_PER_CONNECTION,
            },
            ResidentRuntimeProfile::HighPerformance => Self {
                dns_cache_entry_limit: HIGH_PERFORMANCE_DNS_CACHE_ENTRY_LIMIT,
                dns_routing_cache_entry_limit: DNS_ROUTING_CACHE_ENTRY_LIMIT,
                flight_entry_limit: HIGH_PERFORMANCE_DNS_FLIGHT_ENTRY_LIMIT,
                flight_followers_per_entry: HIGH_PERFORMANCE_DNS_FLIGHT_FOLLOWERS_PER_ENTRY,
                flight_retained_bytes: HIGH_PERFORMANCE_DNS_FLIGHT_RETAINED_BYTES,
                upstream_inflight_limit: 1024,
                upstream_candidate_race_width: DNS_UPSTREAM_CANDIDATE_RACE_WIDTH,
                tcp_udp_hedge: ResidentDnsTcpUdpHedgeProfile::from_runtime_profile(profile),
                target_refresh_concurrency: HIGH_PERFORMANCE_DNS_TARGET_REFRESH_CONCURRENCY,
                target_refresh_queue_depth: HIGH_PERFORMANCE_DNS_TARGET_REFRESH_QUEUE_DEPTH,
                tcp_connections_per_route: HIGH_PERFORMANCE_DNS_TCP_CONNECTIONS_PER_ROUTE,
                tcp_requests_per_connection: HIGH_PERFORMANCE_DNS_TCP_REQUESTS_PER_CONNECTION,
                bind_udp_inflight: HIGH_PERFORMANCE_DNS_BIND_UDP_INFLIGHT,
                bind_tcp_connections: HIGH_PERFORMANCE_DNS_BIND_TCP_CONNECTIONS,
                bind_tcp_queries: HIGH_PERFORMANCE_DNS_BIND_TCP_QUERIES,
                bind_tcp_queries_per_connection:
                    HIGH_PERFORMANCE_DNS_BIND_TCP_QUERIES_PER_CONNECTION,
            },
        }
    }

    pub const fn flight_entry_limit(self) -> usize {
        self.flight_entry_limit
    }

    pub const fn dns_routing_cache_entry_limit(self) -> usize {
        self.dns_routing_cache_entry_limit
    }

    pub const fn dns_cache_entry_limit(self) -> usize {
        self.dns_cache_entry_limit
    }

    pub const fn flight_followers_per_entry(self) -> usize {
        self.flight_followers_per_entry
    }

    pub const fn flight_retained_bytes(self) -> usize {
        self.flight_retained_bytes
    }

    pub const fn upstream_inflight_limit(self) -> usize {
        self.upstream_inflight_limit
    }

    pub const fn upstream_candidate_race_width(self) -> usize {
        self.upstream_candidate_race_width
    }

    pub const fn tcp_udp_hedge(self) -> ResidentDnsTcpUdpHedgeProfile {
        self.tcp_udp_hedge
    }

    pub const fn target_refresh_concurrency(self) -> usize {
        self.target_refresh_concurrency
    }

    pub const fn target_refresh_queue_depth(self) -> usize {
        self.target_refresh_queue_depth
    }

    pub const fn tcp_connections_per_route(self) -> usize {
        self.tcp_connections_per_route
    }

    pub const fn tcp_requests_per_connection(self) -> usize {
        self.tcp_requests_per_connection
    }

    pub const fn bind_udp_inflight(self) -> usize {
        self.bind_udp_inflight
    }

    pub const fn bind_tcp_connections(self) -> usize {
        self.bind_tcp_connections
    }

    pub const fn bind_tcp_listen_backlog(self) -> usize {
        if self.bind_tcp_connections < DNS_BIND_TCP_LISTEN_BACKLOG_FLOOR {
            DNS_BIND_TCP_LISTEN_BACKLOG_FLOOR
        } else {
            self.bind_tcp_connections
        }
    }

    pub const fn bind_tcp_queries(self) -> usize {
        self.bind_tcp_queries
    }

    pub const fn bind_tcp_queries_per_connection(self) -> usize {
        self.bind_tcp_queries_per_connection
    }

    pub fn json(self) -> Value {
        json!({
            "dnsCacheEntryLimit": self.dns_cache_entry_limit,
            "dnsRoutingCacheEntryLimit": self.dns_routing_cache_entry_limit(),
            "flightEntryLimit": self.flight_entry_limit,
            "flightFollowersPerEntry": self.flight_followers_per_entry,
            "flightRetainedBytes": self.flight_retained_bytes,
            "upstreamCandidateRaceWidth": self.upstream_candidate_race_width,
            "tcpUdpHedge": self.tcp_udp_hedge.json(),
            "targetRefreshConcurrency": self.target_refresh_concurrency,
            "targetRefreshQueueDepth": self.target_refresh_queue_depth,
            "tcpConnectionsPerRoute": self.tcp_connections_per_route,
            "tcpRequestsPerConnection": self.tcp_requests_per_connection,
            "bindUdpInflight": self.bind_udp_inflight,
            "bindTcpConnections": self.bind_tcp_connections,
            "bindTcpListenBacklog": self.bind_tcp_listen_backlog(),
            "bindTcpQueries": self.bind_tcp_queries,
            "bindTcpQueriesPerConnection": self.bind_tcp_queries_per_connection,
        })
    }
}
