use std::sync::{Arc, Mutex, MutexGuard};

use crate::{ActiveGenerationSlot, GenerationToken};

#[derive(Debug, Default)]
pub struct GenerationGate {
    active: Mutex<Option<GenerationToken>>,
}

impl GenerationGate {
    pub fn new(active: Option<GenerationToken>) -> Self {
        Self {
            active: Mutex::new(active),
        }
    }

    pub fn active(&self) -> Option<GenerationToken> {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .to_owned()
    }

    pub fn is_active(&self, generation: GenerationToken) -> bool {
        self.active() == Some(generation)
    }

    pub fn resource<T>(self: &Arc<Self>, state: T) -> GenerationFence<T> {
        GenerationFence::new(Arc::clone(self), state)
    }

    pub fn clear(&self) -> Option<GenerationToken> {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    pub(crate) fn with_published<R>(
        &self,
        f: impl FnOnce(GenerationToken) -> Option<R>,
    ) -> Option<R> {
        let guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f((*guard)?)
    }

    pub fn acquire_write(&self, generation: GenerationToken) -> Option<GenerationWritePermit<'_>> {
        let active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *active != Some(generation) {
            return None;
        }
        Some(GenerationWritePermit {
            generation,
            _active: active,
        })
    }

    pub fn with_active<R, E>(
        &self,
        generation: GenerationToken,
        operation: impl FnOnce() -> Result<R, E>,
    ) -> Result<Option<R>, E> {
        let Some(_permit) = self.acquire_write(generation) else {
            return Ok(None);
        };
        operation().map(Some)
    }

    pub fn switch<R, E>(
        &self,
        generation: GenerationToken,
        operation: impl FnOnce() -> Result<R, E>,
    ) -> Result<R, E> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = operation()?;
        *active = Some(generation);
        Ok(result)
    }

    pub fn publish<T>(
        &self,
        generation: GenerationToken,
        active: &ActiveGenerationSlot<T>,
        next: Arc<T>,
    ) -> Arc<T> {
        match self.switch(generation, || {
            Ok::<_, std::convert::Infallible>(active.publish_unchecked(next))
        }) {
            Ok(previous) => previous,
            Err(error) => match error {},
        }
    }
}

pub struct GenerationWritePermit<'a> {
    generation: GenerationToken,
    _active: MutexGuard<'a, Option<GenerationToken>>,
}

impl GenerationWritePermit<'_> {
    pub fn generation(&self) -> GenerationToken {
        self.generation
    }
}

#[derive(Debug)]
pub struct GenerationFence<T> {
    gate: Arc<GenerationGate>,
    state: Mutex<T>,
}

impl<T: Default> Default for GenerationFence<T> {
    fn default() -> Self {
        Self::new(Arc::new(GenerationGate::default()), T::default())
    }
}

impl<T> GenerationFence<T> {
    pub fn new(gate: Arc<GenerationGate>, state: T) -> Self {
        Self {
            gate,
            state: Mutex::new(state),
        }
    }

    pub fn gate(&self) -> &Arc<GenerationGate> {
        &self.gate
    }

    pub fn with_active<R, E>(
        &self,
        generation: GenerationToken,
        operation: impl FnOnce(&mut T) -> Result<R, E>,
    ) -> Result<Option<R>, E> {
        self.gate.with_active(generation, || {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            operation(&mut state)
        })
    }

    pub fn switch<R, E>(
        &self,
        generation: GenerationToken,
        operation: impl FnOnce(&mut T) -> Result<R, E>,
    ) -> Result<R, E> {
        self.gate.switch(generation, || {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            operation(&mut state)
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/generation_fence.rs"]
mod tests;
