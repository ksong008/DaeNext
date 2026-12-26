use std::fmt;
use std::sync::Arc;

use crate::{
    ActiveGenerationSlot, GenerationFence, GenerationGate, GenerationToken, PublicationEpoch,
};

pub struct GenerationCoordinator<T> {
    active_generation: ActiveGenerationSlot<T>,
    generation_gate: Arc<GenerationGate>,
}

impl<T> Clone for GenerationCoordinator<T> {
    fn clone(&self) -> Self {
        Self {
            active_generation: self.active_generation.clone(),
            generation_gate: Arc::clone(&self.generation_gate),
        }
    }
}

impl<T> GenerationCoordinator<T> {
    pub fn with_gate(
        active_generation: ActiveGenerationSlot<T>,
        generation_gate: Arc<GenerationGate>,
    ) -> Self {
        Self {
            active_generation,
            generation_gate,
        }
    }

    pub fn active_generation_slot(&self) -> ActiveGenerationSlot<T> {
        self.active_generation.clone()
    }

    pub fn load(&self) -> Arc<T> {
        self.active_generation.load()
    }

    pub fn load_versioned(&self) -> (PublicationEpoch, Arc<T>) {
        self.active_generation.load_versioned()
    }

    pub fn subscribe_publication(&self) -> tokio::sync::watch::Receiver<PublicationEpoch> {
        self.active_generation.subscribe_publication()
    }

    pub fn generation_gate(&self) -> Arc<GenerationGate> {
        Arc::clone(&self.generation_gate)
    }

    pub fn resource_fence<U>(&self, state: U) -> GenerationFence<U> {
        self.generation_gate.resource(state)
    }

    pub fn is_active(&self, token: GenerationToken) -> bool {
        self.generation_gate.is_active(token)
    }

    /// Select a fresh generation and commit a synchronous reservation under
    /// the publication lock. This never accepts a snapshot from before an await.
    /// Use with_current instead when a caller must validate a specific epoch.
    pub fn reserve_current<R>(
        &self,
        token: impl FnOnce(&T) -> GenerationToken,
        reserve: impl FnOnce(&Arc<T>) -> Option<R>,
    ) -> Option<R> {
        self.generation_gate.with_published(|published| {
            let current = self.active_generation.try_load()?;
            if token(&current) != published {
                return None;
            }
            reserve(&current)
        })
    }

    /// Revalidate a versioned snapshot under the publication gate. Callbacks
    /// reserve work only; do not await or access external resources here.
    pub fn with_current<R>(
        &self,
        publication: PublicationEpoch,
        token: GenerationToken,
        expected: &Arc<T>,
        reserve: impl FnOnce(&T) -> R,
    ) -> Option<R> {
        let _gate = self.generation_gate.acquire_write(token)?;
        let (current_publication, current) = self.active_generation.load_versioned();
        if current_publication != publication || !Arc::ptr_eq(expected, &current) {
            return None;
        }
        Some(reserve(&current))
    }

    pub fn publish(&self, token: GenerationToken, generation: Arc<T>) -> Arc<T> {
        self.generation_gate
            .publish(token, &self.active_generation, generation)
    }

    pub fn publish_with(
        &self,
        token: GenerationToken,
        generation: Arc<T>,
        commit: impl FnOnce(),
    ) -> Arc<T> {
        self.generation_gate
            .switch(token, || {
                commit();
                Ok::<_, std::convert::Infallible>(
                    self.active_generation.publish_unchecked(generation),
                )
            })
            .unwrap_or_else(|error| match error {})
    }

    pub fn clear(&self) -> Option<Arc<T>> {
        self.generation_gate.clear();
        self.active_generation.clear()
    }
}

impl<T: fmt::Debug> fmt::Debug for GenerationCoordinator<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GenerationCoordinator")
            .field("active_generation", &self.active_generation)
            .field("generation_gate", &self.generation_gate)
            .finish()
    }
}

#[cfg(test)]
#[path = "../tests/unit/generation_coordinator.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/generation_coordinator/admission.rs"]
mod admission_tests;
