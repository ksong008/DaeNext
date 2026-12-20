use std::future::Future;

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::sync::mpsc;

use super::*;

pub(super) struct ResidentDnsUdpBindJob {
    pub(super) dns_resources: dns::ResidentDnsResourceLease,
    pub(super) peer: SocketAddr,
    pub(super) dns: Arc<ResidentDnsPlan>,
    pub(super) metrics: Arc<ResidentDataplaneMetrics>,
    pub(super) request: Vec<u8>,
    pub(super) flow_stop: SharedResidentStopSignal,
    pub(super) permit: tokio::sync::OwnedSemaphorePermit,
}

pub(super) struct ResidentDnsUdpBindDispatcher {
    senders: Vec<mpsc::Sender<ResidentDnsUdpBindJob>>,
    workers: tokio::task::JoinSet<usize>,
    next_shard: usize,
}

impl ResidentDnsUdpBindDispatcher {
    pub(super) fn start(
        socket: Arc<TokioUdpSocket>,
        local_addr: SocketAddr,
        event_file: PathBuf,
        event_lock: Arc<Mutex<()>>,
        requested_shards: usize,
        max_inflight: usize,
    ) -> Self {
        let max_inflight = max_inflight.max(1);
        let shard_count = requested_shards.max(1).min(max_inflight);
        let shard_capacity = Self::shard_capacity(max_inflight, shard_count);
        let mut senders = Vec::with_capacity(shard_count);
        let mut workers = tokio::task::JoinSet::new();
        for _ in 0..shard_count {
            let (sender, receiver) = mpsc::channel(shard_capacity);
            senders.push(sender);
            workers.spawn(run_resident_dns_udp_bind_worker_async(
                receiver,
                shard_capacity,
                Arc::clone(&socket),
                local_addr,
                event_file.clone(),
                Arc::clone(&event_lock),
            ));
        }
        Self {
            senders,
            workers,
            next_shard: 0,
        }
    }

    pub(super) fn shard_count(&self) -> usize {
        self.senders.len()
    }

    pub(super) fn try_dispatch(
        &mut self,
        job: ResidentDnsUdpBindJob,
    ) -> Result<(), ResidentDnsUdpBindJob> {
        try_dispatch_round_robin(&self.senders, &mut self.next_shard, job)
    }

    pub(super) async fn shutdown(&mut self, grace: Duration) -> ResidentTaskSetShutdown {
        self.senders.clear();
        shutdown_resident_task_set(&mut self.workers, grace).await
    }

    fn shard_capacity(max_inflight: usize, shard_count: usize) -> usize {
        let shard_count = shard_count.max(1);
        max_inflight
            .max(1)
            .saturating_add(shard_count.saturating_sub(1))
            / shard_count
    }
}

fn try_dispatch_round_robin<T>(
    senders: &[mpsc::Sender<T>],
    next_shard: &mut usize,
    mut value: T,
) -> Result<(), T> {
    if senders.is_empty() {
        return Err(value);
    }
    let start = *next_shard % senders.len();
    for offset in 0..senders.len() {
        let shard = (start + offset) % senders.len();
        match senders[shard].try_send(value) {
            Ok(()) => {
                *next_shard = (shard + 1) % senders.len();
                return Ok(());
            }
            Err(mpsc::error::TrySendError::Full(returned))
            | Err(mpsc::error::TrySendError::Closed(returned)) => value = returned,
        }
    }
    Err(value)
}

async fn run_resident_dns_udp_bind_worker_async(
    receiver: mpsc::Receiver<ResidentDnsUdpBindJob>,
    concurrency: usize,
    socket: Arc<TokioUdpSocket>,
    local_addr: SocketAddr,
    event_file: PathBuf,
    event_lock: Arc<Mutex<()>>,
) -> usize {
    run_bounded_udp_bind_futures(receiver, concurrency, move |job| {
        let ResidentDnsUdpBindJob {
            dns_resources,
            peer,
            dns,
            metrics,
            request,
            flow_stop,
            permit,
        } = job;
        let socket = Arc::clone(&socket);
        let event_file = event_file.clone();
        let event_lock = Arc::clone(&event_lock);
        async move {
            // The plan alone does not keep its forwarders alive across publication.
            let _dns_resources = dns_resources;
            let _ = run_until_resident_stop(
                &flow_stop,
                handle_resident_dns_udp_bind_packet_async(
                    socket, local_addr, peer, dns, metrics, request, event_file, event_lock, permit,
                ),
            )
            .await;
        }
    })
    .await
}

async fn run_bounded_udp_bind_futures<Request, Handler, RequestFuture>(
    mut receiver: mpsc::Receiver<Request>,
    concurrency: usize,
    mut handler: Handler,
) -> usize
where
    Handler: FnMut(Request) -> RequestFuture,
    RequestFuture: Future<Output = ()>,
{
    let concurrency = concurrency.max(1);
    let mut in_flight = FuturesUnordered::new();
    let mut receiver_closed = false;
    let mut completed = 0_usize;
    loop {
        if receiver_closed && in_flight.is_empty() {
            return completed;
        }
        tokio::select! {
            biased;
            Some(()) = in_flight.next(), if !in_flight.is_empty() => {
                completed = completed.saturating_add(1);
            }
            request = receiver.recv(), if !receiver_closed && in_flight.len() < concurrency => {
                match request {
                    Some(request) => in_flight.push(handler(request)),
                    None => receiver_closed = true,
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/dns_listener/udp_dispatcher/tests.rs"]
mod tests;
