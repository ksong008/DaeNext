use super::*;

#[test]
fn udp_runtime_config_bounds_shards_and_derived_queues() {
    let runtime = ResidentUdpRuntimeConfig {
        generation: 9,
        profile: "test",
        session_admission_limit: None,
        session_soft_watermark: 512,
        udp_cold_start: false,
        session_queue_depth: 128,
        session_idle_timeout: Duration::from_secs(120),
        proxy_session_idle_timeout: Duration::from_secs(120),
        runtime_shards: 4,
        dns_direct_socket_limit: 4,
        runtime_worker_threads: 3,
        worker_stack_bytes: 512 * 1024,
        socket_buffer_bytes: 4 * 1024 * 1024,
        dispatch_queue_depth: 512,
        ingress_drain_budget: 128,
        ingress_syscall_batch_limit: 16,
        reply_queue_depth: 512,
        reply_send_batch_limit: 16,
        outbound_send_batch_limit: 16,
        reply_socket_cache_capacity: 512,
        reply_socket_idle_timeout: Duration::from_secs(180),
        direct_response_buffer_idle_timeout: Duration::from_secs(30),
        payload_admission: ResidentUdpPayloadAdmission::new(9, 32 * 1024 * 1024),
        dns_fast_path_concurrency: 512,
        dns_fast_path_queue_depth: 1_024,
        dns_udp_forwarder_queue_depth: 1_024,
        dns_udp_forwarder_pending_limit: 1_024,
        dns_udp_forwarder_inflight_window: 64,
        dns_udp_forwarder_attempts: 3,
        dns_udp_shard_idle_timeout: Duration::from_secs(30),
        dns_proxy_udp_actor_limit: 8,
        shutdown_timeout: RESIDENT_UDP_RESPONSE_TIMEOUT,
    };
    assert!(runtime.runtime_shards >= 1);
    assert!(runtime.per_shard_dispatch_queue_depth() >= 1);
    assert_eq!(
        runtime.resource_inventory()["sessionShards"]["perShardCleanupQueueDepth"],
        json!(0)
    );
    assert!(runtime.payload_pool_capacity() <= 1_024);
    assert_eq!(runtime.resource_inventory()["generation"], json!(9));
}

#[test]
fn default_session_admission_is_automatic_and_keeps_bounded_derived_resources() {
    let sections = ::config::parser::parse_config(
        "global {}\nnode {}\ngroup {}\nrouting { fallback: direct }\ndns {}",
    )
    .unwrap();
    let config = ::config::schema::build_config(&sections).unwrap();
    let resources = ResidentRuntimeResourceConfig::from_config(&config);
    let runtime = ResidentUdpRuntimeConfig::from_resources(
        9,
        &resources,
        ResidentUdpPayloadAdmission::new(9, 32 * 1024 * 1024),
    );

    assert_eq!(runtime.session_admission_limit, None);
    assert!(runtime.session_soft_watermark >= 1);
    assert!(runtime.proxy_session_idle_timeout >= runtime.session_idle_timeout);
    assert_eq!(
        runtime.reply_socket_cache_capacity,
        runtime.session_soft_watermark
    );
    assert_eq!(
        runtime.resource_inventory()["sessionShards"]["sessionAdmission"]["mode"],
        "automatic"
    );
    assert_eq!(
        runtime.resource_inventory()["sessionShards"]["sessionAdmission"]["fixedLimit"],
        Value::Null
    );
}

#[test]
fn configured_session_limit_sizes_fixed_admission_and_reply_socket_cache() {
    let sections = ::config::parser::parse_config(
        "global {}\nnode {}\ngroup {}\nrouting { fallback: direct }\ndns {}",
    )
    .unwrap();
    let mut config = ::config::schema::build_config(&sections).unwrap();
    config.global.resident_udp_session_limit = Some(4_096);
    let resources = ResidentRuntimeResourceConfig::from_config(&config);
    let runtime = ResidentUdpRuntimeConfig::from_resources(
        9,
        &resources,
        ResidentUdpPayloadAdmission::new(9, 32 * 1024 * 1024),
    );

    assert_eq!(runtime.session_admission_limit, Some(4_096));
    assert_eq!(runtime.reply_socket_cache_capacity, 4_096);
    assert_eq!(
        runtime.resource_inventory()["sessionShards"]["sessionAdmission"]["fixedLimit"],
        4_096
    );
    assert_eq!(
        runtime.resource_inventory()["transparentReply"]["socketCacheCapacity"],
        4_096
    );
}

#[test]
fn udp_runtime_topology_keeps_single_core_single_owner() {
    assert_eq!(resident_udp_runtime_topology(8, 1), (1, 0));
}

#[test]
fn udp_runtime_topology_reserves_capacity_for_ingress_owner() {
    assert_eq!(resident_udp_runtime_topology(8, 4), (4, 3));
    assert_eq!(resident_udp_runtime_topology(2, 8), (2, 2));
}

#[test]
fn dns_udp_runtime_config_comes_from_the_generation_resource_contract() {
    let runtime = ResidentUdpRuntimeConfig {
        generation: 12,
        profile: "test",
        session_admission_limit: Some(64),
        session_soft_watermark: 64,
        udp_cold_start: false,
        session_queue_depth: 16,
        session_idle_timeout: Duration::from_secs(120),
        proxy_session_idle_timeout: Duration::from_secs(120),
        runtime_shards: 3,
        dns_direct_socket_limit: 3,
        runtime_worker_threads: 2,
        worker_stack_bytes: 768 * 1024,
        socket_buffer_bytes: 4 * 1024 * 1024,
        dispatch_queue_depth: 96,
        ingress_drain_budget: 16,
        ingress_syscall_batch_limit: 8,
        reply_queue_depth: 96,
        reply_send_batch_limit: 8,
        outbound_send_batch_limit: 8,
        reply_socket_cache_capacity: 64,
        reply_socket_idle_timeout: Duration::from_secs(180),
        direct_response_buffer_idle_timeout: Duration::from_secs(30),
        payload_admission: ResidentUdpPayloadAdmission::new(12, 32 * 1024 * 1024),
        dns_fast_path_concurrency: 32,
        dns_fast_path_queue_depth: 64,
        dns_udp_forwarder_queue_depth: 80,
        dns_udp_forwarder_pending_limit: 72,
        dns_udp_forwarder_inflight_window: 24,
        dns_udp_forwarder_attempts: 4,
        dns_udp_shard_idle_timeout: Duration::from_secs(30),
        dns_proxy_udp_actor_limit: 6,
        shutdown_timeout: Duration::from_millis(900),
    };
    let dns = runtime.dns_udp_runtime_config();
    assert_eq!(dns.generation, 12);
    assert_eq!(dns.direct_shards, 3);
    assert_eq!(dns.proxy_actor_limit, 6);
    assert_eq!(dns.actor_worker_threads, 2);
    assert_eq!(
        dns.worker_stack_bytes,
        RESIDENT_DNS_TRANSPORT_WORKER_STACK_BYTES_MIN
    );
    assert_eq!(
        runtime.resource_inventory()["dnsUdpForwarder"]["workerStackBytes"],
        json!(RESIDENT_DNS_TRANSPORT_WORKER_STACK_BYTES_MIN)
    );
    assert_ne!(dns.worker_stack_bytes, runtime.worker_stack_bytes);
    assert_eq!(dns.queue_depth, 80);
    assert_eq!(dns.pending_limit, 72);
    assert_eq!(dns.inflight_window, 24);
    assert_eq!(dns.attempts, 4);
    assert_eq!(dns.attempt_timeout, Duration::from_millis(1_600));
}

#[test]
fn generation_resource_drain_finishes_before_the_owner_join_deadline() {
    assert!(RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE < RESIDENT_RUNTIME_TASK_JOIN_GRACE);
}

#[test]
fn dns_udp_actor_partitions_preserve_the_generation_limits() {
    let mut runtime = ResidentDnsUdpRuntimeConfig::standalone();
    runtime.queue_depth = 10;
    runtime.pending_limit = 7;
    runtime.inflight_window = 5;
    let partitions = (0..3)
        .map(|index| runtime.actor_partition(index, 3))
        .collect::<Vec<_>>();
    assert_eq!(
        partitions
            .iter()
            .map(|item| item.queue_depth)
            .sum::<usize>(),
        10
    );
    assert_eq!(
        partitions
            .iter()
            .map(|item| item.pending_limit)
            .sum::<usize>(),
        7
    );
    assert_eq!(
        partitions
            .iter()
            .map(|item| item.inflight_window)
            .sum::<usize>(),
        5
    );
}

#[test]
fn dns_direct_expansion_preserves_total_queue_pending_and_inflight_budgets() {
    let sections = ::config::parser::parse_config(
        "global {}\nnode {}\ngroup {}\nrouting { fallback: direct }\ndns {}",
    )
    .unwrap();
    let config = ::config::schema::build_config(&sections).unwrap();
    let resources = ResidentRuntimeResourceConfig::from_config(&config);
    let mut runtime = ResidentUdpRuntimeConfig::from_resources(
        9,
        &resources,
        ResidentUdpPayloadAdmission::new(9, 32 * 1024 * 1024),
    );
    if resources.udp_runtime_shards.explicit_value().is_none() {
        assert!(runtime.dns_direct_socket_limit >= 6);
    }
    runtime.runtime_shards = 2;
    runtime.runtime_worker_threads = 1;
    runtime.dns_direct_socket_limit = 6;
    for (queue, pending, window, count) in [
        (256, 256, 32, 6),
        (3, 24, 7, 3),
        (10, 2, 2, 2),
        (17, 13, 1, 1),
    ] {
        runtime.dns_udp_forwarder_queue_depth = queue;
        runtime.dns_udp_forwarder_pending_limit = pending;
        runtime.dns_udp_forwarder_inflight_window = window;
        let dns = runtime.dns_udp_runtime_config();
        assert_eq!(dns.direct_shards, count);
        assert_eq!(dns.actor_worker_threads, 1);
        let partitions = (0..count)
            .map(|i| dns.actor_partition(i, count))
            .collect::<Vec<_>>();
        assert_eq!(
            partitions.iter().map(|p| p.queue_depth).sum::<usize>(),
            queue
        );
        assert_eq!(
            partitions.iter().map(|p| p.pending_limit).sum::<usize>(),
            pending
        );
        assert_eq!(
            partitions.iter().map(|p| p.inflight_window).sum::<usize>(),
            window
        );
    }
}
