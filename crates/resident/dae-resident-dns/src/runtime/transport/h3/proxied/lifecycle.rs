use std::future::Future;

use super::*;
#[cfg(feature = "test-support")]
use crate::runtime::{
    ProxyDnsRequestContext, ProxyDnsRequestError, ProxyDnsRequestFailure, ProxyDnsRequestStage,
};
#[cfg(feature = "test-support")]
use dae_resident_core::ResidentOwnedTaskShutdownCompletion;

#[cfg(feature = "test-support")]
#[path = "../../../../../tests/support/runtime/transport/h3/proxied/lifecycle/cleanup.rs"]
mod cleanup;
mod model;
mod tasks;

pub use self::model::{
    ProxiedDoh3CleanupDeadline, ProxiedDoh3CleanupOutcome, ProxiedDoh3DriverCompletion,
    ProxiedDoh3EndpointCompletion,
};

pub async fn wait_for_endpoint_idle_until<F>(
    idle: F,
    deadline: ProxiedDoh3CleanupDeadline,
) -> ProxiedDoh3EndpointCompletion
where
    F: Future<Output = ()>,
{
    tasks::wait_for_endpoint_idle_until(idle, deadline).await
}

pub async fn finish_or_abort_driver_task_until(
    driver_task: tokio::task::JoinHandle<()>,
    deadline: ProxiedDoh3CleanupDeadline,
) -> Result<ProxiedDoh3DriverCompletion, String> {
    tasks::finish_or_abort_driver_task_until(driver_task, deadline).await
}

#[cfg(feature = "test-support")]
#[path = "../../../../../tests/support/runtime/transport/h3/proxied/lifecycle/helpers.rs"]
mod test_support;
#[cfg(feature = "test-support")]
pub use self::test_support::{
    PROXIED_DOH3_CANCELLED, ProxiedDoh3Cancellation, ProxiedDoh3ExchangeTarget,
    run_cancelable_proxied_doh3_exchange, run_owned_proxied_doh3_exchange,
    run_owned_proxied_doh3_exchange_observed, run_proxied_doh3_exchange_with_context,
};
