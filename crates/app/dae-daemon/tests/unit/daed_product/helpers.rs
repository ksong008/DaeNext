use super::*;

pub(super) fn product_test_auth_runtime() -> Arc<ProductAuthRuntime> {
    ProductAuthRuntime::start_for_test_config().unwrap()
}

pub(super) fn product_test_control_runtime() -> Arc<ProductControlRuntime> {
    ProductControlRuntime::start(ProductControlRuntimeConfig::for_helper(
        "product-control-runtime",
    ))
    .unwrap()
}
