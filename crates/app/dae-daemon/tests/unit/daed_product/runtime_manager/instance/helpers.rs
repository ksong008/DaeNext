use super::*;

thread_local! {
    pub(super) static PRODUCT_RUNTIME_FAKE_START_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
}

pub(super) struct ProductRuntimeFakeStartOverrideGuard {
    pub(super) previous: Option<bool>,
}

impl Drop for ProductRuntimeFakeStartOverrideGuard {
    fn drop(&mut self) {
        PRODUCT_RUNTIME_FAKE_START_OVERRIDE.with(|value| value.set(self.previous));
    }
}

pub(in crate::daed_product) fn start_product_runtime_instance(
    config: &Config,
    source: &str,
    latency_seed: &[Value],
) -> Result<(ProductRuntimeInstance, Value), String> {
    start_product_runtime_instance_with_dns_reload_snapshot(config, source, latency_seed, None)
}

pub(in crate::daed_product) fn with_product_runtime_fake_start_override<T>(
    enabled: bool,
    operation: impl FnOnce() -> T,
) -> T {
    let previous = PRODUCT_RUNTIME_FAKE_START_OVERRIDE.with(|value| value.replace(Some(enabled)));
    let _guard = ProductRuntimeFakeStartOverrideGuard { previous };
    operation()
}
