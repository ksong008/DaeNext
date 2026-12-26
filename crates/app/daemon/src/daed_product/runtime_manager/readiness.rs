use super::{Ordering, ProductRuntimeManager};

impl ProductRuntimeManager {
    pub(in crate::daed_product) fn set_runtime_required_for_readiness(&self, required: bool) {
        self.runtime_required_for_readiness
            .store(required, Ordering::Release);
    }

    pub(in crate::daed_product) fn runtime_required_for_readiness(&self) -> bool {
        self.runtime_required_for_readiness.load(Ordering::Acquire)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_manager/readiness.rs"]
mod tests;
