use super::*;

impl ResidentDnsUdpActorPool {
    pub fn worker_count(&self) -> Option<usize> {
        self.runtime.lock().ok().and_then(|runtime| {
            runtime
                .as_ref()
                .map(|runtime| runtime.metrics().num_workers())
        })
    }
}
