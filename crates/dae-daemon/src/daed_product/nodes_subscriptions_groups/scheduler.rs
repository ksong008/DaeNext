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

struct OwnedDaemonSubscriptionSchedulerCallbacks {
    control_runtime: Arc<ProductControlRuntime>,
    runtime: Arc<ProductRuntimeManager>,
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
#[path = "../../../tests/unit/daed_product/nodes_subscriptions_groups/scheduler/helpers.rs"]
mod test_helpers;
#[cfg(test)]
pub(crate) use self::test_helpers::refresh_due_subscriptions_for_scheduler;

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/nodes_subscriptions_groups/scheduler/tests.rs"]
mod tests;
