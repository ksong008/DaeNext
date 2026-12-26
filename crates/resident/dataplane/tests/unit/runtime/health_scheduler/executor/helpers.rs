use super::*;

pub(in super::super) fn build_resident_health_runtime(
    config: ResidentHealthRuntimeConfig,
) -> Result<tokio::runtime::Runtime, String> {
    let result = match config.executor {
        ResidentHealthExecutor::CurrentThread => tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(config.max_blocking_threads)
            .enable_io()
            .enable_time()
            .build(),
        ResidentHealthExecutor::MultiThread => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(config.worker_threads)
            .max_blocking_threads(config.max_blocking_threads)
            .thread_name("resident-health-runtime")
            .enable_io()
            .enable_time()
            .build(),
    };
    result.map_err(|err| format!("build resident shared health runtime: {err}"))
}
