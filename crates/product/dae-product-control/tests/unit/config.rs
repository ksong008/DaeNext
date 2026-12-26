use super::*;

fn http_config(profile: ProductHttpProfile) -> ProductHttpWorkerConfig {
    ProductHttpWorkerConfig::from_config_with_profile(None, profile, "test")
}

#[test]
fn single_core_control_runtime_uses_one_worker_and_blocking_thread() {
    for profile in [ProductHttpProfile::Standard, ProductHttpProfile::LowMemory] {
        let config = ProductControlRuntimeConfig::from_parallelism(http_config(profile), 1);
        assert_eq!(config.worker_threads, 1);
        assert_eq!(config.maximum_blocking_threads, 1);
    }
}

#[test]
fn control_runtime_resources_follow_profile_and_parallelism_bounds() {
    let standard = ProductControlRuntimeConfig::from_parallelism(
        http_config(ProductHttpProfile::Standard),
        64,
    );
    assert_eq!(standard.worker_threads, PRODUCT_CONTROL_STANDARD_WORKER_MAX);
    assert_eq!(
        standard.maximum_blocking_threads,
        PRODUCT_CONTROL_STANDARD_BLOCKING_THREAD_MAX
    );
    assert_eq!(
        standard.queue_capacity,
        standard.dns_limit
            + standard.direct_http_limit
            + standard.proxy_http_limit
            + standard.runtime_lifecycle_limit
    );

    let low_memory = ProductControlRuntimeConfig::from_parallelism(
        http_config(ProductHttpProfile::LowMemory),
        64,
    );
    assert_eq!(
        low_memory.worker_threads,
        PRODUCT_CONTROL_LOW_MEMORY_WORKER_MAX
    );
    assert_eq!(
        low_memory.maximum_blocking_threads,
        PRODUCT_CONTROL_LOW_MEMORY_BLOCKING_THREAD_MAX
    );
    assert!(low_memory.queue_capacity < standard.queue_capacity);
}

#[test]
fn helper_control_runtime_uses_the_supplied_control_helper_identity() {
    let config = ProductControlRuntimeConfig::for_helper("daed-geodata");
    assert_eq!(config.thread_name, "daed-geodata");
    assert_eq!(config.worker_threads, 1);
    assert_eq!(config.maximum_blocking_threads, 1);
}

impl ProductControlRuntimeConfig {
    pub(in super::super) fn for_test() -> Self {
        Self::helper_defaults()
    }
}
