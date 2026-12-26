use super::super::PRODUCT_HTTP_LOW_MEMORY_WORKER_STACK_BYTES_DEFAULT;
use super::*;

impl ProductSseRuntimeConfig {
    pub(in super::super) fn for_test() -> Self {
        Self {
            connection_limit: 4,
            per_user_limit: 2,
            queue_capacity: 4,
            worker_stack_bytes: PRODUCT_HTTP_LOW_MEMORY_WORKER_STACK_BYTES_DEFAULT,
            shutdown_timeout: Duration::from_millis(200),
        }
    }
}
