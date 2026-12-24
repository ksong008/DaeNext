use super::*;
use std::sync::atomic::Ordering;
use tokio::sync::mpsc;

#[derive(Debug)]
pub(super) struct Prefetch {
    sender: mpsc::Sender<Job>,
    receiver: Mutex<Option<mpsc::Receiver<Job>>>,
}

#[derive(Debug)]
pub(super) struct Job {
    key: ResidentDnsResponseCacheKey,
    entry: Arc<dae_dns::DnsCacheEntry>,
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
            receiver: Mutex::new(Some(receiver)),
        }
    }

    pub(super) fn enqueue(
        &self,
        plan: &ResidentDnsPlan,
        key: &ResidentDnsResponseCacheKey,
        entry: &Arc<dae_dns::DnsCacheEntry>,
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
            stats.prefetch_skipped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) async fn run(&self, plan: &ResidentDnsPlan, stop: SharedResidentStopSignal) {
        let Some(mut queue) = self.receiver.lock().ok().and_then(|mut guard| guard.take()) else {
            return;
        };
        let mut listener = stop.listener();
        tokio::select! {
            biased;
            _=listener.cancelled()=>{},
            _=async {
                while let Some(job)=queue.recv().await {
                    let stats=&plan.cache.activity;
                    let counter=match job.refresh(plan).await {
                        Ok(true)=>&stats.prefetch_success,
                        Ok(false)=>&stats.prefetch_skipped,
                        Err(_)=>&stats.prefetch_failed,
                    };
                    counter.fetch_add(1,Ordering::Relaxed);
                }
            }=>{},
        }
    }
}

impl Job {
    async fn refresh(self, plan: &ResidentDnsPlan) -> Result<bool, String> {
        let guard = RefreshGuard {
            cache: Arc::clone(&plan.cache),
            key: self.key.clone(),
            entry: self.entry,
        };
        if !available(plan) || !guard.current() {
            return Ok(false);
        }
        let request = DnsPacketView::parse(&self.payload).map_err(|e| e.to_string())?;
        let action = routing::request_action(plan, &self.key.base)?;
        let mut permit = plan
            .cache
            .acquire_flight(std::borrow::Cow::Borrowed(&self.key))?;
        if !permit.registered_leader() || !guard.current() {
            return Ok(false);
        }
        let query = response_routing::Query {
            plan,
            request: &request,
            original_dst: self.original_dst,
            asis_transport: self.asis_transport,
            key: &self.key,
            context: ProxyDnsRequestContext::from_timeout(RESIDENT_UDP_RESPONSE_TIMEOUT),
        };
        // On failure drop the permit so any foreground waiter can elect a
        // leader. Never publish a failed refresh as the answer to a new miss.
        let (wire, _) = query.resolve(action, None, Some(guard)).await?;
        permit.publish(Ok(&wire))?;
        Ok(true)
    }
}
