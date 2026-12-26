use super::*;

impl ProductGeodataUpdateRuntimeConfig {
    pub fn for_test() -> Self {
        Self {
            profile: ProductHttpProfile::LowMemory,
            worker_count: PRODUCT_GEODATA_UPDATE_WORKERS,
            queue_capacity: PRODUCT_GEODATA_UPDATE_QUEUE_CAPACITY,
            worker_stack_bytes:
                dae_product_core::PRODUCT_HTTP_LOW_MEMORY_WORKER_STACK_BYTES_DEFAULT,
            worker_recv_timeout: Duration::from_millis(10),
            shutdown_timeout: Duration::from_millis(100),
            preparation_mode: GeodataPreparationMode::Inline,
        }
    }
}
