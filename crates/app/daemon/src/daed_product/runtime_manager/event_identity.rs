use super::ProductRuntimeManager;

pub(in crate::daed_product) use control_api::runtime::ProductRuntimeEventIdentity;

impl ProductRuntimeManager {
    pub(in crate::daed_product) fn runtime_event_identity(&self) -> ProductRuntimeEventIdentity {
        let coordinator = self.reconciler().event_identity();
        let Ok(inner) = self.inner().lock() else {
            return ProductRuntimeEventIdentity::snapshot_error(coordinator);
        };
        ProductRuntimeEventIdentity::from_snapshot(&inner, coordinator)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_manager/event_identity.rs"]
mod tests;
