use super::*;

const RESIDENT_HEALTH_RUNTIME_WORKERS_MAX: usize = 4;
const RESIDENT_HEALTH_RUNTIME_BLOCKING_THREADS_MAX: usize = 4;
const RESIDENT_HEALTH_BOOTSTRAP_CONCURRENCY_MAX: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResidentHealthExecutor {
    CurrentThread,
    MultiThread,
}

impl ResidentHealthExecutor {
    const fn name(self) -> &'static str {
        match self {
            Self::CurrentThread => "current-thread",
            Self::MultiThread => "multi-thread",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ResidentHealthRuntimeConfig {
    executor: ResidentHealthExecutor,
    worker_threads: usize,
    owner_threads: usize,
    max_blocking_threads: usize,
    available_parallelism: usize,
}

impl ResidentHealthRuntimeConfig {
    pub(crate) fn detect(
        group_count: usize,
        per_group_candidate_concurrency: usize,
        bootstrap_candidate_count: usize,
    ) -> Self {
        let available_parallelism = std::thread::available_parallelism()
            .map(|parallelism| parallelism.get())
            .unwrap_or(1);
        Self::from_parallelism(
            available_parallelism,
            group_count,
            per_group_candidate_concurrency,
            bootstrap_candidate_count,
        )
    }

    pub(super) fn from_parallelism(
        available_parallelism: usize,
        group_count: usize,
        per_group_candidate_concurrency: usize,
        bootstrap_candidate_count: usize,
    ) -> Self {
        let available_parallelism = available_parallelism.max(1);
        let periodic_probe_tasks = group_count
            .saturating_mul(per_group_candidate_concurrency.max(1))
            .max(1);
        let runnable_probe_tasks = periodic_probe_tasks.max(bootstrap_candidate_count.max(1));
        let worker_threads = available_parallelism
            .min(runnable_probe_tasks)
            .clamp(1, RESIDENT_HEALTH_RUNTIME_WORKERS_MAX);
        let max_blocking_threads = available_parallelism
            .min(runnable_probe_tasks)
            .clamp(1, RESIDENT_HEALTH_RUNTIME_BLOCKING_THREADS_MAX);
        if worker_threads == 1 {
            Self {
                executor: ResidentHealthExecutor::CurrentThread,
                worker_threads,
                owner_threads: 0,
                max_blocking_threads,
                available_parallelism,
            }
        } else {
            Self {
                executor: ResidentHealthExecutor::MultiThread,
                worker_threads,
                owner_threads: 1,
                max_blocking_threads,
                available_parallelism,
            }
        }
    }

    pub(super) fn json(self) -> Value {
        json!({
            "executor": self.executor.name(),
            "workerThreads": self.worker_threads,
            "ownerThreads": self.owner_threads,
            "maximumBlockingThreads": self.max_blocking_threads,
            "maximumWorkerThreads": RESIDENT_HEALTH_RUNTIME_WORKERS_MAX,
            "maximumOsThreads": RESIDENT_HEALTH_RUNTIME_WORKERS_MAX
                + 1
                + RESIDENT_HEALTH_RUNTIME_BLOCKING_THREADS_MAX,
            "availableParallelism": self.available_parallelism,
        })
    }

    pub(crate) fn os_thread_count(self) -> usize {
        self.worker_threads.saturating_add(self.owner_threads)
    }

    pub(crate) fn maximum_os_thread_count(self) -> usize {
        self.os_thread_count()
            .saturating_add(self.max_blocking_threads)
    }

    pub(crate) fn bootstrap_concurrency(
        self,
        candidate_count: usize,
        configured_periodic_concurrency: usize,
    ) -> usize {
        self.available_parallelism
            .min(candidate_count.max(1))
            .min(RESIDENT_HEALTH_BOOTSTRAP_CONCURRENCY_MAX)
            .max(configured_periodic_concurrency.max(1))
    }
}

#[cfg(test)]
pub(super) fn build_resident_health_runtime(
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

pub(super) fn resident_health_runtime_contract() -> Value {
    json!({
        "executor": "CPU-aware current-thread or shared multi-thread Tokio runtime",
        "workerDefault": "min(available_parallelism, materialized_groups * per_group_candidate_concurrency, maximumWorkerThreads)",
        "blockingThreadDefault": "min(available_parallelism, materialized_groups * per_group_candidate_concurrency, maximumBlockingThreads)",
        "maximumWorkerThreads": RESIDENT_HEALTH_RUNTIME_WORKERS_MAX,
        "maximumBlockingThreads": RESIDENT_HEALTH_RUNTIME_BLOCKING_THREADS_MAX,
        "maximumOsThreads": RESIDENT_HEALTH_RUNTIME_WORKERS_MAX
            + 1
            + RESIDENT_HEALTH_RUNTIME_BLOCKING_THREADS_MAX,
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/health_scheduler/executor/tests.rs"]
mod tests;
