use super::*;

pub(in crate::daed_product) use dae_product_control::runtime::ProductRuntimeEventIdentity;

impl ProductRuntimeManager {
    pub(in crate::daed_product) fn runtime_event_identity(&self) -> ProductRuntimeEventIdentity {
        let coordinator = self.reconciler().summary();
        let Ok(inner) = self.inner().lock() else {
            return ProductRuntimeEventIdentity::lock_error(&coordinator);
        };
        ProductRuntimeEventIdentity::from_state(&inner, &coordinator)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_manager/event_identity/tests.rs"]
mod tests;
