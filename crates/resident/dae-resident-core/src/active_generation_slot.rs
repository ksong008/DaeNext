use std::sync::{
    Arc, RwLock,
    atomic::{AtomicU64, Ordering},
};

use crate::PublicationEpoch;

#[derive(Debug)]
struct ActiveGenerationSlotInner<T> {
    generation: RwLock<Option<Arc<T>>>,
    publication: AtomicU64,
    publication_signal: tokio::sync::watch::Sender<PublicationEpoch>,
}

#[derive(Debug)]
pub struct ActiveGenerationSlot<T> {
    inner: Arc<ActiveGenerationSlotInner<T>>,
}

impl<T> Clone for ActiveGenerationSlot<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> ActiveGenerationSlot<T> {
    pub fn new(generation: Arc<T>) -> Self {
        let (publication_signal, _) = tokio::sync::watch::channel(PublicationEpoch::INITIAL);
        Self {
            inner: Arc::new(ActiveGenerationSlotInner {
                generation: RwLock::new(Some(generation)),
                publication: AtomicU64::new(PublicationEpoch::INITIAL.get()),
                publication_signal,
            }),
        }
    }

    pub(crate) fn try_load(&self) -> Option<Arc<T>> {
        self.inner
            .generation
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn load(&self) -> Arc<T> {
        self.try_load()
            .expect("resident active generation slot was cleared during terminal shutdown")
    }

    pub fn load_versioned(&self) -> (PublicationEpoch, Arc<T>) {
        let active = self
            .inner
            .generation
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let generation = active
            .as_ref()
            .map(Arc::clone)
            .expect("resident active generation slot was cleared during terminal shutdown");
        let publication = PublicationEpoch::new(self.inner.publication.load(Ordering::Acquire));
        (publication, generation)
    }

    /// Validate a snapshot acquired with load_versioned without re-locking
    /// the generation while processing a batch. New flows still need admission.
    pub fn is_current_publication(&self, epoch: PublicationEpoch) -> bool {
        self.inner.publication.load(Ordering::Acquire) == epoch.get()
    }

    pub fn subscribe_publication(&self) -> tokio::sync::watch::Receiver<PublicationEpoch> {
        self.inner.publication_signal.subscribe()
    }

    pub(crate) fn publish_unchecked(&self, generation: Arc<T>) -> Arc<T> {
        let mut active = self
            .inner
            .generation
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = active
            .replace(generation)
            .expect("resident active generation slot was cleared before publication");
        let publication =
            PublicationEpoch::new(self.inner.publication.fetch_add(1, Ordering::Release)).next();
        self.inner.publication_signal.send_replace(publication);
        previous
    }

    pub fn clear(&self) -> Option<Arc<T>> {
        self.inner
            .generation
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

#[cfg(test)]
#[path = "../tests/unit/active_generation_slot.rs"]
mod tests;
