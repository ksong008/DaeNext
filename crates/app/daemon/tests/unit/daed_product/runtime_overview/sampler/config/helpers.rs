use super::*;

impl ProductRuntimeSamplerConfig {
    pub(in super::super) fn for_test() -> Self {
        Self::new(
            Duration::from_millis(20),
            Duration::from_secs(1),
            PRODUCT_RUNTIME_SAMPLER_STACK_BYTES,
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
    }
}
