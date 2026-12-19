use super::*;
use crate::ResidentRuntimeTaskRole;

#[derive(Debug)]
struct NoopHooks;

impl ResidentRuntimeAllocatorHooks for NoopHooks {
    fn thread_start(&self) {}
    fn thread_stop(&self) {}
    fn activate(&self, _handle: tokio::runtime::Handle) {}
    fn deactivate(&self) {}
}

fn executor() -> ResidentRuntimeExecutor {
    ResidentRuntimeExecutor::new(
        ResidentRuntimeExecutorConfig::new(1, 2 * 1024 * 1024),
        Arc::new(NoopHooks),
    )
    .expect("runtime executor")
}

#[test]
fn executor_uses_at_least_one_worker_and_reports_config() {
    let mut executor = ResidentRuntimeExecutor::new(
        ResidentRuntimeExecutorConfig::new(0, 0),
        Arc::new(NoopHooks),
    )
    .expect("runtime executor");
    assert_eq!(executor.worker_threads(), 1);
    assert_eq!(executor.json()["workerStackBytes"], 1);
    executor.shutdown(Duration::from_millis(100));
}

#[test]
fn executor_joins_ready_tasks_without_head_of_line_blocking() {
    let mut executor = executor();
    let runtime = executor.handle();
    let tasks = vec![
        crate::registered_resident_async_runtime_task(
            "blocked",
            "test",
            ResidentRuntimeTaskRole::Workload,
            runtime.spawn(std::future::pending()),
        ),
        crate::registered_resident_async_runtime_task(
            "ready",
            "test",
            ResidentRuntimeTaskRole::Workload,
            runtime.spawn(async {}),
        ),
    ];
    let shutdown = executor.join_tasks(tasks, Instant::now() + Duration::from_millis(25));
    assert_eq!(shutdown.joined, 1);
    assert_eq!(shutdown.cancelled, 1);
    assert_eq!(shutdown.timed_out, 1);
    executor.shutdown(Duration::from_millis(100));
}

#[test]
fn executor_can_shutdown_twice() {
    let mut executor = executor();
    executor.shutdown(Duration::from_millis(100));
    executor.shutdown(Duration::from_millis(100));
}
