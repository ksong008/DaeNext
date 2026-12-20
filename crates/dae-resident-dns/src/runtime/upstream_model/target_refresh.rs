use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, Weak};
use tokio::sync::mpsc;

use dae_resident_core::SharedResidentStopSignal;

use super::target_cache::ResidentDnsResolvedTargetCache;

pub type ResidentDnsTargetRefreshOwnerTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

type ResidentDnsTargetResolver = Box<
    dyn FnOnce(Duration) -> Pin<Box<dyn Future<Output = Result<ResolvedHostAddrs, String>> + Send>>
        + Send,
>;

pub struct ResidentDnsTargetRefreshRequest {
    cache: Weak<ResidentDnsResolvedTargetCache>,
    resolver: Option<ResidentDnsTargetResolver>,
}

impl ResidentDnsTargetRefreshRequest {
    async fn run(mut self) {
        let Some(cache) = self.cache.upgrade() else {
            return;
        };
        let Some(resolver) = self.resolver.take() else {
            return;
        };
        let result = resolver(cache.refresh_interval()).await;
        cache.complete_background_refresh(result);
    }
}

impl Drop for ResidentDnsTargetRefreshRequest {
    fn drop(&mut self) {
        if let Some(cache) = self.cache.upgrade() {
            cache.cancel_background_refresh();
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResidentDnsTargetRefreshHandle {
    sender: mpsc::Sender<ResidentDnsTargetRefreshRequest>,
}

impl ResidentDnsTargetRefreshHandle {
    pub fn try_schedule<F, Fut>(&self, cache: &Arc<ResidentDnsResolvedTargetCache>, resolver: F)
    where
        F: FnOnce(Duration) -> Fut + Send + 'static,
        Fut: Future<Output = Result<ResolvedHostAddrs, String>> + Send + 'static,
    {
        let request = ResidentDnsTargetRefreshRequest {
            cache: Arc::downgrade(cache),
            resolver: Some(Box::new(move |refresh_interval| {
                Box::pin(resolver(refresh_interval))
            })),
        };
        let _ = self.sender.try_send(request);
    }
}

pub struct ResidentDnsTargetRefreshOwner {
    receiver: Mutex<Option<mpsc::Receiver<ResidentDnsTargetRefreshRequest>>>,
    concurrency: usize,
}

impl std::fmt::Debug for ResidentDnsTargetRefreshOwner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResidentDnsTargetRefreshOwner")
            .field("concurrency", &self.concurrency)
            .finish_non_exhaustive()
    }
}

impl ResidentDnsTargetRefreshOwner {
    pub fn new(
        resources: ResidentDnsResourceProfile,
    ) -> (Arc<Self>, ResidentDnsTargetRefreshHandle) {
        Self::with_limits(
            resources.target_refresh_concurrency(),
            resources.target_refresh_queue_depth(),
        )
    }

    fn with_limits(
        concurrency: usize,
        queue_depth: usize,
    ) -> (Arc<Self>, ResidentDnsTargetRefreshHandle) {
        let (sender, receiver) = mpsc::channel(queue_depth.max(1));
        (
            Arc::new(Self {
                receiver: Mutex::new(Some(receiver)),
                concurrency: concurrency.max(1),
            }),
            ResidentDnsTargetRefreshHandle { sender },
        )
    }

    pub fn take_task(
        &self,
        stop: SharedResidentStopSignal,
    ) -> Result<Option<ResidentDnsTargetRefreshOwnerTask>, String> {
        let receiver = self
            .receiver
            .lock()
            // Option::take keeps the sole receiver identity valid after an
            // unwind. Recover the same receiver; never create a second one.
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        Ok(receiver.map(|receiver| {
            Box::pin(run_resident_dns_target_refresh_owner(
                receiver,
                self.concurrency,
                stop,
            )) as ResidentDnsTargetRefreshOwnerTask
        }))
    }
}

async fn run_resident_dns_target_refresh_owner(
    mut receiver: mpsc::Receiver<ResidentDnsTargetRefreshRequest>,
    concurrency: usize,
    stop: SharedResidentStopSignal,
) {
    let concurrency = concurrency.max(1);
    let mut active = FuturesUnordered::new();
    let mut receiver_closed = false;
    let mut stop_listener = stop.listener();
    loop {
        if receiver_closed && active.is_empty() {
            return;
        }
        tokio::select! {
            _ = stop_listener.cancelled() => {
                receiver.close();
                return;
            }
            _ = active.next(), if !active.is_empty() => {}
            request = receiver.recv(), if !receiver_closed && active.len() < concurrency => {
                match request {
                    Some(request) => active.push(request.run()),
                    None => receiver_closed = true,
                }
            }
        }
    }
}

#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "../../../tests/unit/runtime/upstream_model/target_refresh/tests.rs"]
mod tests;
