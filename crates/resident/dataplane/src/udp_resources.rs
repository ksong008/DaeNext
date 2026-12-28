use super::*;

const RESIDENT_UDP_REPLY_SHARDS_MAX: usize = 2;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResidentUdpRuntimeConfig {
    pub(crate) generation: u64,
    pub(crate) profile: &'static str,
    pub(crate) session_admission_limit: Option<usize>,
    pub(crate) session_soft_watermark: usize,
    pub(crate) session_queue_depth: usize,
    pub(crate) udp_cold_start: bool,
    pub(crate) session_idle_timeout: Duration,
    pub(crate) proxy_session_idle_timeout: Duration,
    pub(crate) runtime_shards: usize,
    pub(crate) dns_direct_socket_limit: usize,
    pub(crate) runtime_worker_threads: usize,
    pub(crate) worker_stack_bytes: usize,
    pub(crate) socket_buffer_bytes: usize,
    pub(crate) dispatch_queue_depth: usize,
    pub(crate) ingress_drain_budget: usize,
    pub(crate) ingress_syscall_batch_limit: usize,
    pub(crate) reply_queue_depth: usize,
    pub(crate) reply_send_batch_limit: usize,
    pub(crate) outbound_send_batch_limit: usize,
    pub(crate) reply_socket_cache_capacity: usize,
    pub(crate) reply_socket_idle_timeout: Duration,
    pub(crate) direct_response_buffer_idle_timeout: Duration,
    pub(crate) payload_admission: ResidentUdpPayloadAdmission,
    pub(crate) dns_fast_path_concurrency: usize,
    pub(crate) dns_fast_path_queue_depth: usize,
    pub(crate) dns_udp_forwarder_queue_depth: usize,
    pub(crate) dns_udp_forwarder_pending_limit: usize,
    pub(crate) dns_udp_forwarder_inflight_window: usize,
    pub(crate) dns_udp_forwarder_attempts: usize,
    pub(crate) dns_udp_shard_idle_timeout: Duration,
    pub(crate) dns_proxy_udp_actor_limit: usize,
    pub(crate) shutdown_timeout: Duration,
}

impl ResidentUdpRuntimeConfig {
    pub(crate) fn from_resources(
        generation: u64,
        resources: &ResidentRuntimeResourceConfig,
        payload_admission: ResidentUdpPayloadAdmission,
    ) -> Self {
        let session_soft_watermark = resources.udp_session_limit.value().max(1);
        let session_admission_limit = resources.udp_session_limit.explicit_value();
        let session_queue_depth = resources.udp_session_queue_depth.value().max(1);
        let requested_runtime_shards = resources.udp_runtime_shards.value().max(1);
        let available_parallelism = std::thread::available_parallelism()
            .map(|parallelism| parallelism.get())
            .unwrap_or(1);
        let (runtime_shards, runtime_worker_threads) =
            resident_udp_runtime_topology(requested_runtime_shards, available_parallelism);
        let dispatch_queue_depth = resources
            .udp_dispatch_queue_depth
            .value()
            .max(runtime_shards);
        let runtime_profile = resources.runtime_profile.profile;
        Self {
            generation,
            profile: runtime_profile.name(),
            session_admission_limit,
            session_soft_watermark,
            session_queue_depth,
            udp_cold_start: runtime_profile == ResidentRuntimeProfile::LowMemory
                && resources.udp_session_queue_depth.explicit_value().is_none(),
            session_idle_timeout: runtime_profile.udp_session_idle_timeout(),
            proxy_session_idle_timeout: runtime_profile.udp_proxy_session_idle_timeout(),
            runtime_shards,
            // Socket capacity is separate from the CPU-bound executor.
            // Keep explicit shard overrides and existing larger profiles.
            dns_direct_socket_limit: if resources.udp_runtime_shards.explicit_value().is_some() {
                runtime_shards
            } else {
                runtime_shards.max(6)
            },
            runtime_worker_threads,
            worker_stack_bytes: resources.tcp_flow_stack_bytes.value(),
            socket_buffer_bytes: resources.udp_socket_buffer_bytes.value(),
            dispatch_queue_depth,
            ingress_drain_budget: session_queue_depth,
            ingress_syscall_batch_limit: runtime_profile.udp_syscall_batch_limit(),
            reply_queue_depth: dispatch_queue_depth,
            reply_send_batch_limit: runtime_profile.udp_syscall_batch_limit(),
            outbound_send_batch_limit: if cfg!(feature = "test-scalar-udp-send") {
                1
            } else {
                runtime_profile.udp_syscall_batch_limit()
            },
            reply_socket_cache_capacity: session_admission_limit.unwrap_or(session_soft_watermark),
            reply_socket_idle_timeout: resources
                .runtime_profile
                .profile
                .udp_reply_socket_idle_timeout(),
            direct_response_buffer_idle_timeout: resources
                .runtime_profile
                .profile
                .udp_direct_response_buffer_idle_timeout(),
            payload_admission,
            dns_fast_path_concurrency: resources.dns_fast_path_concurrency.value().max(1),
            dns_fast_path_queue_depth: resources.dns_fast_path_queue_depth.value().max(1),
            dns_udp_forwarder_queue_depth: resources.dns_udp_forwarder_queue_depth.value().max(1),
            dns_udp_forwarder_pending_limit: resources
                .dns_udp_forwarder_pending_limit
                .value()
                .max(1)
                .min(u16::MAX as usize + 1),
            dns_udp_forwarder_inflight_window: runtime_profile
                .dns_udp_forwarder_inflight_window_default(),
            dns_udp_forwarder_attempts: resources.dns_udp_forwarder_attempts.value().max(1),
            dns_udp_shard_idle_timeout: runtime_profile.dns_udp_shard_idle_timeout(),
            dns_proxy_udp_actor_limit: resources.dns_proxy_udp_actors.value().max(1),
            shutdown_timeout: RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE,
        }
    }

    pub(crate) fn session_resource_budget_bytes(&self) -> usize {
        // The profile is already resolved when this runtime configuration is built.
        match self.profile {
            "low-memory" => ResidentRuntimeProfile::LowMemory.udp_session_resource_budget_bytes(),
            "high-performance" => {
                ResidentRuntimeProfile::HighPerformance.udp_session_resource_budget_bytes()
            }
            _ => ResidentRuntimeProfile::Balanced.udp_session_resource_budget_bytes(),
        }
    }

    pub(crate) fn payload_pool_capacity(&self) -> usize {
        self.session_soft_watermark
            .saturating_mul(self.session_queue_depth)
            .clamp(16, 1_024)
    }

    pub(crate) fn per_shard_dispatch_queue_depth(&self) -> usize {
        self.dispatch_queue_depth
            .div_ceil(self.runtime_shards.max(1))
            .max(1)
    }

    pub(crate) fn reply_shards(&self) -> usize {
        self.runtime_shards
            .min(RESIDENT_UDP_REPLY_SHARDS_MAX)
            .min(self.reply_queue_depth)
            .min(self.reply_socket_cache_capacity)
            .max(1)
    }

    pub(crate) fn dns_udp_runtime_config(&self) -> ResidentDnsUdpRuntimeConfig {
        let direct_shards = self
            .dns_direct_socket_limit
            .min(self.dns_udp_forwarder_inflight_window)
            .min(self.dns_udp_forwarder_queue_depth)
            .min(self.dns_udp_forwarder_pending_limit)
            .max(1);
        ResidentDnsUdpRuntimeConfig {
            generation: self.generation,
            direct_shards,
            proxy_actor_limit: self
                .dns_proxy_udp_actor_limit
                .min(self.dns_udp_forwarder_queue_depth)
                .min(self.dns_udp_forwarder_pending_limit)
                .max(1),
            actor_worker_threads: self.runtime_worker_threads.max(1),
            worker_stack_bytes: RESIDENT_DNS_TRANSPORT_WORKER_STACK_BYTES_MIN,
            socket_buffer_bytes: self.socket_buffer_bytes,
            queue_depth: self.dns_udp_forwarder_queue_depth,
            pending_limit: self.dns_udp_forwarder_pending_limit,
            inflight_window: self
                .dns_udp_forwarder_inflight_window
                .min(self.dns_udp_forwarder_pending_limit)
                .max(1),
            send_batch_limit: self.ingress_syscall_batch_limit,
            attempts: self.dns_udp_forwarder_attempts,
            attempt_timeout: ResidentDnsUdpRuntimeConfig::attempt_timeout_for(
                self.dns_udp_forwarder_attempts,
            ),
            shard_idle_timeout: self.dns_udp_shard_idle_timeout,
            actor_idle_timeout: None,
            shutdown_timeout: self.shutdown_timeout,
            payload_admission: self.payload_admission.clone(),
        }
    }

    pub(crate) fn resource_inventory(&self) -> Value {
        let dns_udp = self.dns_udp_runtime_config();
        json!({
            "schemaVersion": 2,
            "generation": self.generation,
            "profile": self.profile,
            "ingress": {
                "owner": "resident-udp-ingress",
                "drainBudget": self.ingress_drain_budget,
                "syscallBatchLimit": self.ingress_syscall_batch_limit,
            },
            "sessionShards": {
                "owner": "resident-udp-session-shards",
                "count": self.runtime_shards,
                "workerThreads": self.runtime_worker_threads,
                "workerStackBytes": self.worker_stack_bytes,
                "sessionAdmission": {
                    "mode": if self.session_admission_limit.is_some() { "fixed" } else { "automatic" },
                    "fixedLimit": self.session_admission_limit,
                    "softWatermark": self.session_soft_watermark,
                },
                "perSessionQueueDepth": self.session_queue_depth,
                "outboundSendBatchLimit": self.outbound_send_batch_limit,
                "dispatchQueueDepth": self.dispatch_queue_depth,
                "perShardDispatchQueueDepth": self.per_shard_dispatch_queue_depth(),
                "perShardCleanupQueueDepth": 0,
                "completion": "shard-owned-drivers",
                "affinity": "stable-session-hash",
            },
            "transparentReply": {
                "owner": "resident-udp-reply-shards",
                "shards": self.reply_shards(),
                "queueDepth": self.reply_queue_depth,
                "socketCacheCapacity": self.reply_socket_cache_capacity,
                "socketIdleTimeoutMs": self.reply_socket_idle_timeout.as_millis(),
                "sendBatchLimit": self.reply_send_batch_limit,
            },
            "queuedPayload": {
                "limitBytes": self.payload_admission.limit(),
            },
            "dnsFastPath": {
                "owner": "resident-dns-fast-path-dispatcher",
                "concurrency": self.dns_fast_path_concurrency,
                "queueDepth": self.dns_fast_path_queue_depth,
            },
            "dnsUdpForwarder": {
                "owner": "resident-dns-udp-forwarder-actors",
                "directActors": dns_udp.direct_shards,
                "proxyActorLimit": dns_udp.proxy_actor_limit,
                "actorWorkerThreads": self.runtime_worker_threads.max(1),
                "workerStackBytes": dns_udp.worker_stack_bytes,
                "queueDepth": self.dns_udp_forwarder_queue_depth,
                "pendingLimit": self.dns_udp_forwarder_pending_limit,
                "inflightWindow": self.dns_udp_forwarder_inflight_window,
                "sendBatchLimit": dns_udp.send_batch_limit,
                "attempts": self.dns_udp_forwarder_attempts,
                "attemptTimeoutMs": ResidentDnsUdpRuntimeConfig::attempt_timeout_for(self.dns_udp_forwarder_attempts).as_millis(),
                "shardIdleTimeoutMs": dns_udp.shard_idle_timeout.as_millis(),
            },
            "deadlines": {
                "sessionIdleMs": self.session_idle_timeout.as_millis(),
                "proxySessionIdleMs": self.proxy_session_idle_timeout.as_millis(),
                "dnsSessionIdleMs": RESIDENT_UDP_DNS_SESSION_IDLE_TIMEOUT.as_millis(),
                "requestMs": RESIDENT_UDP_RESPONSE_TIMEOUT.as_millis(),
                "shutdownMs": self.shutdown_timeout.as_millis(),
            },
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/runtime/udp_resources.rs"]
mod tests;
