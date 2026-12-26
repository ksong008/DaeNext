use super::super::{ProductSseAdmission, json};
use super::*;

#[test]
fn job_completion_releases_metrics_and_admission_during_unwind() {
    let config = ProductSseRuntimeConfig::for_test();
    let admission = Arc::new(ProductSseAdmission::new(config));
    let lease = admission.acquire(7).unwrap();
    let metrics = Arc::new(ProductHttpMetrics::default());
    metrics.opened();
    metrics.sse_enqueued();
    metrics.sse_dequeued();

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _completion = ProductSseJobCompletion {
            admission: lease,
            ui_session: None,
            http_metrics: Arc::clone(&metrics),
            metrics: Arc::clone(&metrics),
        };
        panic!("exercise SSE completion unwind");
    }));
    assert!(result.is_err());

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["activeConnections"], json!(0));
    assert_eq!(snapshot["activeSseConnections"], json!(0));
    assert_eq!(snapshot["sseRuntime"]["queueDepth"], json!(0));
    assert_eq!(snapshot["sseRuntime"]["completedTotal"], json!(1));
    let first = admission.acquire(7).unwrap();
    let second = admission.acquire(7).unwrap();
    drop((first, second));
}
