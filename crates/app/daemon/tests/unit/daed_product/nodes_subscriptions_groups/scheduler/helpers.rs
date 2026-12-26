use super::super::product_test_control_runtime;
use super::*;

pub(crate) fn refresh_due_subscriptions_for_scheduler(
    state: &Path,
    config_dir: &Path,
    runtime: &ProductRuntimeManager,
    now_unix: u64,
) -> io::Result<Value> {
    let mut invalid_cron = InvalidCronLogTracker::default();
    let control_runtime = product_test_control_runtime();
    refresh_due_subscriptions_for_scheduler_with_tracker(
        &control_runtime,
        state,
        config_dir,
        runtime,
        now_unix,
        &mut invalid_cron,
    )
}

pub(super) fn refresh_due_subscriptions_for_scheduler_with_tracker(
    control_runtime: &ProductControlRuntime,
    state: &Path,
    config_dir: &Path,
    runtime: &ProductRuntimeManager,
    now_unix: u64,
    invalid_cron: &mut InvalidCronLogTracker,
) -> io::Result<Value> {
    let callbacks = DaemonSubscriptionSchedulerCallbacks {
        control_runtime,
        runtime,
    };
    control_api::subscription::refresh_due_subscriptions_with_callbacks(
        &callbacks,
        state,
        config_dir,
        now_unix,
        invalid_cron,
    )
}

pub(super) struct DaemonSubscriptionSchedulerCallbacks<'a> {
    pub(super) control_runtime: &'a ProductControlRuntime,
    pub(super) runtime: &'a ProductRuntimeManager,
}

impl SubscriptionSchedulerCallbacks for DaemonSubscriptionSchedulerCallbacks<'_> {
    fn refresh_subscription(
        &self,
        state: &Path,
        config_dir: &Path,
        subscription_id: i64,
    ) -> io::Result<Value> {
        refresh_subscription_from_remote(self.control_runtime, state, config_dir, subscription_id)
    }

    fn apply_runtime(
        &self,
        state: &Path,
        config_dir: &Path,
        requested: bool,
    ) -> SubscriptionSchedulerRuntimeApply {
        let result = apply_runtime_after_subscription_change(
            state,
            config_dir,
            self.runtime,
            requested,
            "subscription-scheduler",
        );
        SubscriptionSchedulerRuntimeApply {
            requested: result.requested,
            applied: result.applied,
            report: result.report.unwrap_or(Value::Null),
            error: result.error,
        }
    }

    fn append_log(&self, config_dir: &Path, state: &Path, level: &str, message: &str) {
        let _ = append_log_for_config(config_dir, state, level, message);
    }
}
