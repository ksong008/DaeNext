use super::*;
use std::sync::{Mutex, OnceLock, TryLockError};

static ALLOCATOR_RECLAIM_GATE: OnceLock<Mutex<()>> = OnceLock::new();

pub(super) fn allocator_reclaim_impl(_reason: AllocatorReclaimReason) -> (&'static str, Value) {
    allocator_with_reclaim_gate("global", || {}, allocator_reclaim_backend)
}

pub(super) fn allocator_with_reclaim_gate<F, B>(
    scope: &'static str,
    on_busy: B,
    operation: F,
) -> (&'static str, Value)
where
    F: FnOnce() -> (&'static str, Value),
    B: FnOnce(),
{
    let gate = ALLOCATOR_RECLAIM_GATE.get_or_init(|| Mutex::new(()));
    let _guard = match gate.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::WouldBlock) => {
            on_busy();
            return (
                "merged_pending",
                json!({
                    "operation": "allocator_reclaim_gate",
                    "reason": "reclaim_in_progress",
                    "scope": scope,
                    "trailingEvaluation": true,
                }),
            );
        }
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
    };
    operation()
}

#[cfg(feature = "allocator-jemalloc")]
fn allocator_reclaim_backend() -> (&'static str, Value) {
    use tikv_jemalloc_ctl::epoch;

    let epoch_before = epoch::advance().ok();
    let (thread_cache_flush_ok, thread_cache_flush) =
        cooperative::allocator_flush_registered_worker_caches();
    let narenas = match mallctl::read_u32(b"arenas.narenas\0") {
        Ok(value) => value,
        Err(err) => {
            return (
                "fail",
                json!({
                    "operation": "jemalloc_arena_purge",
                    "threadCacheFlush": thread_cache_flush,
                    "workerCacheFlush": thread_cache_flush,
                    "threadCacheScope": "registered-workers-and-calling-thread",
                    "arenaPurgeScope": "all-initialized-arenas",
                    "error": err,
                }),
            );
        }
    };
    let mut failures = Vec::new();
    let mut skipped = 0_u64;
    let mut attempted = 0_u64;
    for arena in 0..narenas {
        let initialized_key = format!("arena.{arena}.initialized\0");
        match mallctl::read_bool(initialized_key.as_bytes()) {
            Ok(true) => {}
            Ok(false) => {
                skipped = skipped.saturating_add(1);
                continue;
            }
            Err(error) => {
                failures.push(json!({
                    "arena": arena,
                    "step": "read_initialized",
                    "error": error,
                }));
                continue;
            }
        }

        attempted = attempted.saturating_add(1);
        let key = format!("arena.{arena}.purge\0");
        if let Err(error) = mallctl::command(key.as_bytes()) {
            failures.push(json!({
                "arena": arena,
                "step": "purge",
                "error": error,
            }));
        }
    }
    let epoch_after = epoch::advance().ok();
    let system_allocator_trim = trim_system_allocator_sidecar();
    let status = if failures.is_empty() && thread_cache_flush_ok {
        "pass"
    } else {
        "partial"
    };
    (
        status,
        json!({
            "operation": "jemalloc_thread_tcache_flush_and_arena_purge",
            "threadCacheFlush": thread_cache_flush,
            "workerCacheFlush": thread_cache_flush,
            "threadCacheScope": "registered-workers-and-calling-thread",
            "arenaPurgeScope": "all-initialized-arenas",
            "arenasObserved": narenas,
            "arenasAttempted": attempted,
            "arenasSkipped": skipped,
            "failures": failures,
            "systemAllocatorTrim": system_allocator_trim,
            "epochBefore": epoch_before,
            "epochAfter": epoch_after,
        }),
    )
}

#[cfg(all(
    feature = "allocator-jemalloc",
    target_os = "linux",
    target_env = "gnu"
))]
fn trim_system_allocator_sidecar() -> Value {
    // Rust allocations use jemalloc in this build, while linked C libraries such as
    // BoringSSL can still retain freed pages in glibc arenas. Lifecycle reclaim must
    // cover both allocators or a successful runtime replacement cannot return to the
    // cold-start RSS baseline.
    let result = unsafe { libc::malloc_trim(0) };
    json!({
        "operation": "malloc_trim",
        "result": result,
        "scope": "linked-c-libraries",
        "status": "pass",
    })
}

#[cfg(all(
    feature = "allocator-jemalloc",
    target_os = "linux",
    target_env = "gnu"
))]
pub(crate) fn allocator_trim_native_heap(
    minimum_free: u64,
    last_attempt_rss: Option<u64>,
) -> (Option<u64>, Value) {
    let anonymous_rss = || {
        std::fs::read_to_string("/proc/self/smaps_rollup")
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("Anonymous:"))?
            .split_ascii_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
            .map(|kib| kib.saturating_mul(1024))
    };
    let mut next_attempt_rss = None;
    let (status, mut detail) = allocator_with_reclaim_gate(
        "native-heap",
        || {},
        || {
            // Use the original ABI to support binaries linked against older glibc.
            // The low 32 bits are a lower bound for the free chunk total.
            let free = u64::from(unsafe { libc::mallinfo() }.fordblks as u32);
            if free < minimum_free {
                return (
                    "skipped",
                    json!({"reason": "free_chunks_below_threshold", "freeChunkBytes": free}),
                );
            }
            let Some(before) = anonymous_rss() else {
                return ("skipped", json!({"reason": "anonymous_rss_unavailable"}));
            };
            if last_attempt_rss.is_some_and(|last| before.saturating_sub(last) < minimum_free) {
                return (
                    "skipped",
                    json!({"reason": "anonymous_rss_has_not_regrown"}),
                );
            }
            let started = Instant::now();
            let trim = trim_system_allocator_sidecar();
            let trim_elapsed = started.elapsed();
            let after = anonymous_rss();
            next_attempt_rss = Some(after.unwrap_or(before));
            (
                "executed",
                json!({
                    "freeChunkBytes": free,
                    "trim": trim,
                    "trimElapsedMicros": trim_elapsed.as_micros(),
                    "anonymousRssBeforeBytes": before,
                    "anonymousRssAfterBytes": after,
                }),
            )
        },
    );
    detail["status"] = json!(status);
    (next_attempt_rss, detail)
}

#[cfg(all(
    feature = "allocator-jemalloc",
    not(all(target_os = "linux", target_env = "gnu"))
))]
fn trim_system_allocator_sidecar() -> Value {
    json!({
        "operation": "malloc_trim",
        "reason": "linked C allocator trim is only available on Linux glibc targets",
        "scope": "linked-c-libraries",
        "status": "unsupported",
    })
}

#[cfg(all(test, feature = "allocator-jemalloc"))]
mod tests {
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
}

#[cfg(not(feature = "allocator-jemalloc"))]
fn allocator_reclaim_backend() -> (&'static str, Value) {
    if !system_allocator_trim_enabled() {
        return (
            "skipped",
            json!({
                "operation": "system_allocator_noop",
                "reason": format!(
                    "system allocator trim is disabled by environment; set {ALLOCATOR_SYSTEM_TRIM_ENV}=1 to enable it"
                ),
            }),
        );
    }
    system_allocator_trim()
}

#[cfg(not(feature = "allocator-jemalloc"))]
fn system_allocator_trim_enabled() -> bool {
    let value = std::env::var(ALLOCATOR_SYSTEM_TRIM_ENV)
        .or_else(|_| std::env::var(ALLOCATOR_SYSTEM_TRIM_LEGACY_ENV));
    system_allocator_trim_enabled_from(value.ok().as_deref())
}

#[cfg(not(feature = "allocator-jemalloc"))]
fn system_allocator_trim_enabled_from(value: Option<&str>) -> bool {
    value
        .map(|value| {
            matches!(
                value.trim(),
                "1" | "true" | "TRUE" | "on" | "ON" | "yes" | "YES"
            )
        })
        // Explicit reclaim requests should have the same physical effect under
        // the system allocator as they do under jemalloc. The variable remains
        // an opt-out compatibility switch for constrained deployments.
        .unwrap_or(true)
}

#[cfg(all(test, not(feature = "allocator-jemalloc")))]
mod system_tests {
    use super::*;

    #[test]
    fn system_allocator_reclaim_defaults_to_enabled_and_respects_opt_out() {
        assert!(system_allocator_trim_enabled_from(None));
        for value in ["1", "true", "on", "YES"] {
            assert!(system_allocator_trim_enabled_from(Some(value)));
        }
        for value in ["0", "false", "off", "NO"] {
            assert!(!system_allocator_trim_enabled_from(Some(value)));
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn system_allocator_reclaim_executes_glibc_trim() {
        let (status, detail) = system_allocator_trim();
        assert_eq!(status, "pass");
        assert_eq!(detail["operation"], "malloc_trim");
    }
}

#[cfg(all(
    not(feature = "allocator-jemalloc"),
    target_os = "linux",
    target_env = "gnu"
))]
fn system_allocator_trim() -> (&'static str, Value) {
    let result = unsafe { libc::malloc_trim(0) };
    (
        "pass",
        json!({
            "operation": "malloc_trim",
            "result": result,
        }),
    )
}

#[cfg(all(
    not(feature = "allocator-jemalloc"),
    not(all(target_os = "linux", target_env = "gnu"))
))]
fn system_allocator_trim() -> (&'static str, Value) {
    (
        "unsupported",
        json!({
            "operation": "malloc_trim",
            "reason": "malloc_trim is only available on Linux glibc targets",
        }),
    )
}
