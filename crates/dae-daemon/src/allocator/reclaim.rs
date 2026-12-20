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
#[path = "../../tests/unit/allocator/reclaim/tests.rs"]
mod tests;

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
#[path = "../../tests/unit/allocator/reclaim/system_tests.rs"]
mod system_tests;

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
