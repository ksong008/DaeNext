use std::sync::{Arc, Mutex};

use crate::{ProductRuntimeReconciler, ProductRuntimeState, RuntimeApplyCoordinator};

#[derive(Debug)]
pub struct ProductRuntimeDomain<R, T, E> {
    reconciler: ProductRuntimeReconciler<T, E>,
    lifecycle: Arc<Mutex<()>>,
    state: Arc<Mutex<ProductRuntimeState<R>>>,
}

impl<R, T, E> ProductRuntimeDomain<R, T, E>
where
    T: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + std::fmt::Display + From<String> + 'static,
{
    pub fn new(coordinator: RuntimeApplyCoordinator) -> Self {
        Self::with_gate_error(coordinator, |err| E::from(err.to_string()))
    }

    pub fn with_gate_error(
        coordinator: RuntimeApplyCoordinator,
        gate_error: fn(crate::ReloadGateError) -> E,
    ) -> Self {
        Self {
            reconciler: ProductRuntimeReconciler::with_gate_error(coordinator, gate_error),
            lifecycle: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(ProductRuntimeState::default())),
        }
    }

    pub fn reconciler(&self) -> &ProductRuntimeReconciler<T, E> {
        &self.reconciler
    }

    pub fn lifecycle(&self) -> &Arc<Mutex<()>> {
        &self.lifecycle
    }

    pub fn state(&self) -> &Arc<Mutex<ProductRuntimeState<R>>> {
        &self.state
    }
}

#[cfg(test)]
#[path = "../tests/unit/domain.rs"]
mod tests;
