use super::*;
#[test]
fn latency_events_coalesce_and_require_snapshot_after_eviction() {
    let mut job = LatencyJobRecord::queued(9, 1000, 1, "test".into());
    job.status = "running";
    job.feed.last = Instant::now() + Duration::from_secs(1);
    for id in 1..=1000 {
        job.feed.pending.push(json!({"id":id}));
        job.feed.dirty = true;
        job.publish(false);
    }
    assert_eq!(job.feed.seq, 1);
    job.feed.last = Instant::now() - Duration::from_millis(301);
    job.publish(false);
    assert_eq!(job.feed.frames.len(), 1);
    assert_eq!(
        job.feed.frames[0]["delta_results"]
            .as_array()
            .unwrap()
            .len(),
        1000
    );
    let manager = LatencyJobManager::default();
    for _ in 0..32 {
        job.publish(true);
    }
    manager.install(job).unwrap();
    assert!(manager.latency_events(9, 1).is_none());
    let (frames, terminal) = manager.latency_events(9, 2).unwrap();
    assert!(!terminal);
    assert_eq!(frames.len(), 32);
    let cancelling = manager.request_cancel(9).unwrap().to_value();
    let (frames, _) = manager.latency_events(9, 34).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["progress"]["status"], "cancelling");
    assert_eq!(frames[0]["event_seq"], cancelling["snapshot_seq"]);
}
