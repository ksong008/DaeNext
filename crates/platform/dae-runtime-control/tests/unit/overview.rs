use super::*;

#[test]
fn runtime_overview_matches_golden_fixture() {
    let fixture = dae_golden::load_json("engine/runtime_overview/basic.json").unwrap();
    let no_control = &fixture["no_control_plane"];
    let snapshot = RuntimeStatsSnapshot {
        updated_at_unix: no_control["updated_at_unix"].as_i64().unwrap(),
        upload_rate: no_control["upload_rate"].as_u64().unwrap(),
        download_rate: no_control["download_rate"].as_u64().unwrap(),
        upload_total: no_control["upload_total"].as_u64().unwrap(),
        download_total: no_control["download_total"].as_u64().unwrap(),
        active_connections: no_control["active_connections"].as_i64().unwrap() as i32,
        udp_sessions: no_control["udp_sessions"].as_i64().unwrap() as i32,
        udp_task_queues: no_control["udp_task_queues"].as_i64().unwrap() as i32,
        udp_task_drop_total: no_control["udp_task_drop_total"].as_u64().unwrap(),
        packet_sniffer_sessions: no_control["packet_sniffer_sessions"].as_i64().unwrap() as i32,
        rss_bytes: no_control["rss_bytes"].as_u64().unwrap(),
        heap_alloc_bytes: no_control["heap_alloc_bytes"].as_u64().unwrap(),
        goroutines: no_control["goroutines"].as_i64().unwrap() as i32,
        dns: DnsObservabilityStats {
            dns_cache_hit_total: no_control["dns_cache_hit_total"].as_u64().unwrap(),
            ..DnsObservabilityStats::default()
        },
        samples: vec![RuntimeTrafficSample {
            timestamp_unix: no_control["samples"][0]["timestamp_unix"].as_i64().unwrap(),
            upload_rate: no_control["samples"][0]["upload_rate"].as_u64().unwrap(),
            download_rate: no_control["samples"][0]["download_rate"].as_u64().unwrap(),
        }],
    };
    let overview = RuntimeOverview::from_snapshot(snapshot, None);
    assert_eq!(
        overview.upload_rate,
        no_control["upload_rate"].as_u64().unwrap()
    );
    assert_eq!(
        overview.dns.dns_cache_hit_total,
        no_control["dns_cache_hit_total"].as_u64().unwrap()
    );

    let scoped = &fixture["scoped_udp_task_pool"];
    let overview = RuntimeOverview::from_snapshot(
        RuntimeStatsSnapshot {
            udp_task_queues: scoped["snapshot_queue_input"].as_i64().unwrap() as i32,
            udp_task_drop_total: scoped["snapshot_drop_input"].as_u64().unwrap(),
            packet_sniffer_sessions: scoped["packet_sniffer_kept"].as_i64().unwrap() as i32,
            ..RuntimeStatsSnapshot::default()
        },
        Some((
            scoped["udp_task_queues"].as_i64().unwrap() as i32,
            scoped["udp_task_drop_total"].as_u64().unwrap(),
        )),
    );
    assert_eq!(
        overview.udp_task_queues,
        scoped["udp_task_queues"].as_i64().unwrap() as i32
    );
    assert_eq!(
        overview.packet_sniffer_sessions,
        scoped["packet_sniffer_kept"].as_i64().unwrap() as i32
    );
}
