use super::*;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn native_heap_trim_observes_free_chunks_and_requires_rss_regrowth() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let mut blocks = Vec::new();
    for _ in 0..4096 {
        let block = unsafe { libc::malloc(8192) };
        assert!(!block.is_null());
        unsafe { std::ptr::write_bytes(block, 1, 8192) };
        blocks.push(block);
    }
    // Keep the final chunk alive so freeing the preceding chunks does not
    // release the arena's top chunk before the trim is measured.
    let last = blocks.pop().unwrap();
    for block in blocks {
        unsafe { libc::free(block) };
    }
    let minimum = 16 * 1024 * 1024;
    let (rss, skipped) = allocator_trim_native_heap(minimum, Some(u64::MAX));
    assert!(rss.is_none());
    assert_eq!(skipped["reason"], "anonymous_rss_has_not_regrown");
    let (rss, trimmed) = allocator_trim_native_heap(minimum, None);
    assert!(rss.is_some(), "{trimmed}");
    assert_eq!(trimmed["status"], "executed");
    assert_eq!(trimmed["trim"]["operation"], "malloc_trim");
    assert!(trimmed["freeChunkBytes"].as_u64().unwrap() >= minimum);
    unsafe { libc::free(last) };
}

#[test]
fn generic_reclaim_purges_every_initialized_arena() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let (status, report) = allocator_reclaim_impl(AllocatorReclaimReason::IdleMemoryPressure);

    assert_eq!(status, "pass", "{report}");
    assert_eq!(report["arenaPurgeScope"], json!("all-initialized-arenas"));
    assert!(report["arenasObserved"].as_u64().unwrap_or(0) > 0);
    assert!(report["arenasAttempted"].as_u64().unwrap_or(0) > 0);
    assert_eq!(report["failures"], json!([]));
    assert_eq!(
        report["systemAllocatorTrim"]["scope"],
        json!("linked-c-libraries")
    );
}

#[test]
fn scoped_and_global_reclaim_never_overlap() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(0);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
    let global = std::thread::spawn(move || {
        allocator_with_reclaim_gate(
            "global",
            || {},
            || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                ("pass", json!({"operation": "test-global"}))
            },
        )
    });

    entered_rx
        .recv_timeout(std::time::Duration::from_secs(3))
        .expect("global reclaim did not acquire the gate");
    let (status, detail) = allocator_purge_control_plane_arena();
    release_tx.send(()).unwrap();
    let (global_status, _) = global.join().unwrap();

    assert_eq!(global_status, "pass");
    assert_eq!(status, "subsumed");
    assert_eq!(detail["subsumedBy"], json!("global"));
    assert_eq!(detail["gateDetail"]["trailingEvaluation"], json!(true));
}
