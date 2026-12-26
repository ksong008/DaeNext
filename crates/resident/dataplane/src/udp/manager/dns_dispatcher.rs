use std::future::Future;

use futures_util::{StreamExt, stream::FuturesUnordered};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::*;

struct ResidentDnsFastPathRequest {
    packet: UdpOriginalDstPacket,
    original_dst: SocketAddr,
}

struct ResidentDnsFastPathActiveGuard {
    metrics: Arc<ResidentDataplaneMetrics>,
    finished: bool,
}

impl ResidentDnsFastPathActiveGuard {
    fn new(metrics: Arc<ResidentDataplaneMetrics>) -> Self {
        metrics.dns_fast_path_started();
        Self {
            metrics,
            finished: false,
        }
    }

    fn finish(mut self, failed: bool) {
        self.metrics.dns_fast_path_finished(failed);
        self.finished = true;
    }
}

impl Drop for ResidentDnsFastPathActiveGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.metrics.dns_fast_path_cancelled();
        }
    }
}

#[derive(Clone)]
pub(super) struct ResidentDnsFastPathHandle {
    sender: mpsc::Sender<ResidentDnsFastPathRequest>,
    closing: Arc<AtomicBool>,
    metrics: Arc<ResidentDataplaneMetrics>,
    udp_reply: UdpReplyHandle,
}

pub(super) struct ResidentDnsFastPathDispatcher {
    handle: ResidentDnsFastPathHandle,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<usize>,
}

impl ResidentDnsFastPathDispatcher {
    pub(super) fn start(
        dns: ResidentDnsDispatcher,
        udp_reply: UdpReplyHandle,
        metrics: Arc<ResidentDataplaneMetrics>,
        concurrency: usize,
        queue_depth: usize,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(queue_depth.max(1));
        let (stop, stop_receiver) = oneshot::channel();
        let closing = Arc::new(AtomicBool::new(false));
        let task_metrics = Arc::clone(&metrics);
        let task_reply = udp_reply.clone();
        let task = tokio::spawn(async move {
            run_resident_dns_fast_path_dispatcher(
                dns,
                task_reply,
                task_metrics,
                receiver,
                stop_receiver,
                concurrency.max(1),
            )
            .await
        });
        Self {
            handle: ResidentDnsFastPathHandle {
                sender,
                closing,
                metrics,
                udp_reply,
            },
            stop: Some(stop),
            task,
        }
    }

    pub(super) fn handle(&self) -> ResidentDnsFastPathHandle {
        self.handle.clone()
    }

    pub(super) async fn shutdown(mut self, deadline: time::Instant) -> Value {
        self.handle.closing.store(true, Ordering::Release);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let shutdown = shutdown_resident_owned_task(&mut self.task, deadline).await;
        let status = shutdown.status();
        let safety_status = shutdown.safety_status();
        let graceful = shutdown.graceful();
        let completion_mode = shutdown.completion_mode();
        json!({
            "status": status,
            "safetyStatus": safety_status,
            "graceful": graceful,
            "completionMode": completion_mode,
            "completed": shutdown.output,
            "taskJoined": shutdown.joined,
            "taskForced": shutdown.forced,
            "taskCancelled": shutdown.cancelled,
            "taskPanicked": shutdown.panicked,
            "joinError": shutdown.error,
        })
    }
}

impl ResidentDnsFastPathHandle {
    pub(super) fn try_dispatch(
        &self,
        packet: UdpOriginalDstPacket,
        original_dst: SocketAddr,
    ) -> bool {
        self.metrics.add_upload(packet.payload.len());
        let request = ResidentDnsFastPathRequest {
            packet,
            original_dst,
        };
        if self.closing.load(Ordering::Acquire) {
            self.reject(request);
            return false;
        }
        match self.sender.try_send(request) {
            Ok(()) => {
                self.metrics.dns_fast_path_queued();
                true
            }
            Err(mpsc::error::TrySendError::Full(request))
            | Err(mpsc::error::TrySendError::Closed(request)) => {
                self.reject(request);
                false
            }
        }
    }

    fn reject(&self, request: ResidentDnsFastPathRequest) {
        self.metrics.dns_fast_path_rejected();
        let Ok(response) = ResidentDnsDispatcher::server_failure_response(&request.packet.payload)
        else {
            return;
        };
        let _ = self.udp_reply.try_send_detached(
            request.original_dst,
            request.packet.peer,
            response,
            true,
        );
    }
}

async fn run_resident_dns_fast_path_dispatcher(
    dns: ResidentDnsDispatcher,
    udp_reply: UdpReplyHandle,
    metrics: Arc<ResidentDataplaneMetrics>,
    receiver: mpsc::Receiver<ResidentDnsFastPathRequest>,
    stop: oneshot::Receiver<()>,
    concurrency: usize,
) -> usize {
    run_bounded_dns_futures(receiver, stop, concurrency, move |request| {
        run_resident_dns_fast_path_request(
            dns.clone(),
            udp_reply.clone(),
            Arc::clone(&metrics),
            request,
        )
    })
    .await
}

async fn run_bounded_dns_futures<Request, Handler, RequestFuture>(
    mut receiver: mpsc::Receiver<Request>,
    mut stop: oneshot::Receiver<()>,
    concurrency: usize,
    mut handler: Handler,
) -> usize
where
    Handler: FnMut(Request) -> RequestFuture,
    RequestFuture: Future<Output = ()>,
{
    let mut in_flight = FuturesUnordered::new();
    let mut stopping = false;
    let mut completed = 0_usize;
    loop {
        if stopping && receiver.is_empty() && in_flight.is_empty() {
            break;
        }
        tokio::select! {
            biased;
            _ = &mut stop, if !stopping => {
                stopping = true;
                receiver.close();
            }
            Some(()) = in_flight.next(), if !in_flight.is_empty() => {
                completed = completed.saturating_add(1);
            }
            request = receiver.recv(), if in_flight.len() < concurrency => {
                match request {
                    Some(request) => {
                        in_flight.push(handler(request));
                    }
                    None => stopping = true,
                }
            }
        }
    }
    completed
}

async fn run_resident_dns_fast_path_request(
    dns: ResidentDnsDispatcher,
    udp_reply: UdpReplyHandle,
    metrics: Arc<ResidentDataplaneMetrics>,
    request: ResidentDnsFastPathRequest,
) {
    let active = ResidentDnsFastPathActiveGuard::new(Arc::clone(&metrics));
    let mut failed = false;
    let response = match time::timeout(
        RESIDENT_UDP_RESPONSE_TIMEOUT,
        dns.query_udp_from(
            request.packet.peer,
            request.original_dst,
            &request.packet.payload,
        ),
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(_)) | Err(_) => {
            failed = true;
            match ResidentDnsDispatcher::server_failure_response(&request.packet.payload) {
                Ok(response) => response,
                Err(_) => {
                    active.finish(true);
                    return;
                }
            }
        }
    };
    let response_len = response.len();
    if udp_reply
        .send(request.original_dst, request.packet.peer, response)
        .await
        .is_ok()
    {
        metrics.add_download(response_len);
    } else {
        failed = true;
    }
    active.finish(failed);
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/manager/dns_dispatcher.rs"]
mod tests;
