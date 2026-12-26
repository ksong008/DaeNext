use std::sync::{Arc, Mutex};

use crate::{
    ProductRuntimeReconciler, ProductRuntimeState, RuntimeApplyCoordinator,
    RuntimeTransitionIdentity,
};

/// A coherent, allocation-free read of the counters and admission flags.
/// No runtime, configuration, or diagnostic payload is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeRevision {
    pub lifecycle_epoch: u64,
    pub reload_count: u64,
    pub allocator_publication_id: u64,
    pub running: bool,
    pub reconciliation_required: bool,
    pub transition_identity: Option<RuntimeTransitionIdentity>,
}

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

    pub fn revision(&self) -> Option<RuntimeRevision> {
        let state = self.state.lock().ok()?;
        Some(RuntimeRevision {
            lifecycle_epoch: state.lifecycle_epoch,
            reload_count: state.reload_count,
            allocator_publication_id: state.allocator_publication_id,
            running: state.runtime.is_some(),
            reconciliation_required: state.apply.reconciliation_required(),
            transition_identity: state.transition_identity,
        })
    }

    pub fn current_config(&self) -> Option<Arc<config::Config>> {
        self.state.lock().ok()?.config.clone()
    }

    pub fn active_generation(&self) -> Option<String> {
        self.state.lock().ok()?.active_generation.clone()
    }

    pub fn begin_apply_generation(&self) -> Option<String> {
        Some(self.state.lock().ok()?.begin_apply_generation())
    }

    pub fn set_apply_generation_phase(&self, generation: &str, phase: &str) -> bool {
        self.state
            .lock()
            .is_ok_and(|mut state| state.set_apply_generation_phase(generation, phase))
    }

    pub fn finish_apply_generation(
        &self,
        generation: &str,
        phase: &str,
        failure: Option<(&str, &str)>,
        reconciliation_required: bool,
    ) -> bool {
        self.state.lock().is_ok_and(|mut state| {
            state.finish_apply_generation(generation, phase, failure, reconciliation_required)
        })
    }

    pub fn state(&self) -> &Arc<Mutex<ProductRuntimeState<R>>> {
        &self.state
    }
}

#[cfg(test)]
#[path = "../tests/unit/domain.rs"]
mod tests;
