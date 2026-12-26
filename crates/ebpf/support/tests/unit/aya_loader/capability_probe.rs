use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn permission_errors_remain_distinct_from_missing_kernel_support() {
    assert_eq!(
        outcome(Ok::<_, std::io::Error>(true)),
        AyaProbeOutcome::Supported
    );
    assert_eq!(
        outcome(Ok::<_, std::io::Error>(false)),
        AyaProbeOutcome::Unsupported
    );
    let result = outcome(Err(std::io::Error::from_raw_os_error(libc::EPERM)));
    assert_eq!(result.status(), "probe-error");
    assert!(result.error().unwrap().contains("PermissionDenied"));
}

#[test]
fn repeated_and_concurrent_initialization_runs_probes_once() {
    let cache = OnceLock::new();
    let calls = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let report = cached_probe_report(&cache, || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    AyaCapabilityProbeReport {
                        entries: Vec::new(),
                        elapsed_micros: 7,
                    }
                });
                assert_eq!(report.elapsed_micros, 7);
            });
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
