use super::*;
#[cfg(test)]
use dae_product_control::subscription::InvalidCronLogTracker;
use dae_product_control::subscription::{
    SubscriptionSchedulerCallbacks, SubscriptionSchedulerRuntimeApply,
};

pub(crate) use dae_product_control::subscription::validate_subscription_cron_expression;

pub(crate) fn notify_subscription_scheduler() {
    dae_product_control::subscription::notify_subscription_scheduler();
}

pub(crate) fn start_subscription_scheduler(
    state: PathBuf,
    config_dir: PathBuf,
    runtime: Arc<ProductRuntimeManager>,
    control_runtime: Arc<ProductControlRuntime>,
) -> io::Result<SubscriptionSchedulerHandle> {
    let callbacks = Arc::new(OwnedDaemonSubscriptionSchedulerCallbacks {
        control_runtime: Arc::clone(&control_runtime),
        runtime: Arc::clone(&runtime),
    });
    dae_product_control::subscription::start_subscription_scheduler(state, config_dir, callbacks)
}

pub(crate) use dae_product_control::subscription::SubscriptionSchedulerHandle;

#[cfg(test)]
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

#[cfg(test)]
fn refresh_due_subscriptions_for_scheduler_with_tracker(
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
    dae_product_control::subscription::refresh_due_subscriptions_with_callbacks(
        &callbacks,
        state,
        config_dir,
        now_unix,
        invalid_cron,
    )
}

#[cfg(test)]
struct DaemonSubscriptionSchedulerCallbacks<'a> {
    control_runtime: &'a ProductControlRuntime,
    runtime: &'a ProductRuntimeManager,
}

struct OwnedDaemonSubscriptionSchedulerCallbacks {
    control_runtime: Arc<ProductControlRuntime>,
    runtime: Arc<ProductRuntimeManager>,
}

#[cfg(test)]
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

impl SubscriptionSchedulerCallbacks for OwnedDaemonSubscriptionSchedulerCallbacks {
    fn refresh_subscription(
        &self,
        state: &Path,
        config_dir: &Path,
        subscription_id: i64,
    ) -> io::Result<Value> {
        refresh_subscription_from_remote(&self.control_runtime, state, config_dir, subscription_id)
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
            &self.runtime,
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

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/nodes_subscriptions_groups/scheduler/tests.rs"]
mod tests;
