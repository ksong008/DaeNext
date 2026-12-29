use super::*;
use crate::outcome::{self, Kind};
use std::sync::atomic::Ordering;
use tokio::sync::mpsc;

#[derive(Debug)]
pub(super) struct Prefetch {
    sender: mpsc::Sender<Job>,
    upstreams: Mutex<BTreeMap<u8, Arc<tokio::sync::Semaphore>>>,
    receiver: Mutex<Option<mpsc::Receiver<Job>>>,
}

#[derive(Debug)]
pub(super) struct Job {
    key: ResidentDnsResponseCacheKey,
    entry: Arc<dns::DnsCacheEntry>,
    payload: Vec<u8>,
    original_dst: SocketAddr,
    asis_transport: Option<ResidentDnsAsisTransport>,
}

fn available(plan: &ResidentDnsPlan) -> bool {
    budget::prefetch_available(plan.forwarders.resources)
        && plan.domain_routing.as_ref().is_none_or(|r| r.active())
}

impl Prefetch {
    pub(super) fn new() -> Self {
        let (sender, receiver) = mpsc::channel(16);
        Self {
            sender,
            upstreams: Default::default(),
            receiver: Mutex::new(Some(receiver)),
        }
    }

    pub(super) fn enqueue(
        &self,
        plan: &ResidentDnsPlan,
        key: &ResidentDnsResponseCacheKey,
        entry: &Arc<dns::DnsCacheEntry>,
        payload: &[u8],
        original_dst: SocketAddr,
        asis_transport: Option<ResidentDnsAsisTransport>,
    ) {
        let stats = &plan.cache.activity;
        if payload.len() <= 512
            && available(plan)
            && let Ok(slot) = self.sender.try_reserve()
        {
            slot.send(Job {
                key: key.clone(),
                entry: Arc::clone(entry),
                payload: payload.to_vec(),
                original_dst,
                asis_transport,
            });
            stats.prefetch_queued.fetch_add(1, Ordering::Relaxed);
        } else {
            plan.cache.retry_prefetch(key, entry);
            stats.prefetch_skipped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn reserve(
        &self,
        index: u8,
        profile: ResidentDnsResourceProfile,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let limit = if profile.upstream_inflight_limit() <= 128 {
            1
        } else {
            2
        };
        let pool = self
            .upstreams
            .lock()
            .ok()?
            .entry(index)
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(limit)))
            .clone();
        pool.try_acquire_owned().ok()
    }

    pub(super) async fn run(&self, plan: &ResidentDnsPlan, stop: SharedResidentStopSignal) {
        let Some(mut queue) = self.receiver.lock().ok().and_then(|mut guard| guard.take()) else {
            return;
        };
        let mut listener = stop.listener();
        use futures_util::{StreamExt, stream::FuturesUnordered};
        let limit = match plan.forwarders.resources.upstream_inflight_limit() {
            0..=128 => 2,
            129..=512 => 4,
            _ => 8,
        };
        let mut running = FuturesUnordered::new();
        loop {
            tokio::select! {
                biased;
                _=listener.cancelled()=>break,
                _=running.next(), if !running.is_empty()=>{},
                job=queue.recv(), if running.len()<limit=>{
                    let Some(job)=job else{break};
                    running.push(job.execute(plan));
                }
            }
        }
    }
}

impl Job {
    async fn execute(self, plan: &ResidentDnsPlan) {
        let stats = &plan.cache.activity;
        struct Active<'a>(&'a std::sync::atomic::AtomicU64);
        impl Drop for Active<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        stats.refreshing.fetch_add(1, Ordering::Relaxed);
        let _active = Active(&stats.refreshing);
        let operation = outcome::PREFETCH.begin();
        let result = self.refresh(plan).await;
        operation.finish(&result, |kind| *kind);
        if !matches!(result,Ok(kind) if kind!=Kind::Skipped) {
            plan.cache.retry_prefetch(&self.key, &self.entry);
        }
        match result {
            Ok(Kind::Skipped) => &stats.prefetch_skipped,
            Ok(_) => &stats.prefetch_success,
            Err(_) => &stats.prefetch_failed,
        }
        .fetch_add(1, Ordering::Relaxed);
    }

    async fn refresh(&self, plan: &ResidentDnsPlan) -> outcome::Result<Kind> {
        let guard = RefreshGuard {
            cache: Arc::clone(&plan.cache),
            key: self.key.clone(),
            entry: Arc::clone(&self.entry),
        };
        if !available(plan) || !guard.current() {
            return Ok(Kind::Skipped);
        }
        let request =
            DnsPacketView::parse(&self.payload).map_err(|e| Kind::Protocol.error(e.to_string()))?;
        let action =
            routing::request_action(plan, &self.key.base).map_err(|e| Kind::Policy.error(e))?;
        // Never register a background leader in the foreground registry.
        // The entry's refresh_attempted bit owns this version until completion.
        let query = response_routing::Query {
            plan,
            request: &request,
            view_ecs: None,
            original_dst: self.original_dst,
            asis_transport: self.asis_transport,
            key: &self.key,
            context: ProxyDnsRequestContext::from_timeout(std::time::Duration::from_secs(2)),
        };
        query
            .resolve(action, None, Some(guard))
            .await
            .map(|v| v.kind)
    }
}
