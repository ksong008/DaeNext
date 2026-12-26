use super::*;
use serde_json::json;

#[test]
fn seen_links_deduplicate_runtime_snapshots_by_link_identity() {
    let mut seen = LatencyProbeSeenLinks::default();
    seen.record_snapshots(&[
        json!({"linkHash": runtime_link_hash("socks5://one.example:1080")}),
        json!({"linkHash": runtime_link_hash("socks5://one.example:1080")}),
    ]);

    assert_eq!(seen.len(), 1);
    assert!(seen.contains_link("socks5://one.example:1080"));
    assert!(!seen.contains_link("socks5://two.example:1080"));
}
