use super::{
    AllocatorReclaimBusyKind, AllocatorReclaimWorker, AllocatorWorkerKind, AppState, Arc,
    GeodataKind, HttpRequest, HttpResponse, ProductGeodataUpdateContext, ProductHttpMetrics,
    ProductHttpWorkerConfig, TcpStream, Value, allocator_reclaim_busy,
    allocator_register_reclaim_worker, io, json, write_http_response_for_request,
};

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/geodata/update_runtime.rs"]
mod tests;

pub(in crate::daed_product) type ProductGeodataUpdateRuntime =
    control_api::geodata::ProductGeodataUpdateRuntime<
        ProductGeodataUpdateContext,
        DaemonGeodataUpdateJob,
    >;

pub(crate) struct DaemonGeodataUpdateJob {
    stream: TcpStream,
    request: HttpRequest,
    kind: GeodataKind,
    http_metrics: Arc<ProductHttpMetrics>,
}

impl control_api::geodata::ProductGeodataUpdateJob for DaemonGeodataUpdateJob {
    fn complete(self, result: io::Result<Value>) {
        let Self {
            mut stream,
            request,
            kind,
            http_metrics,
        } = self;
        let response = super::super::geodata_update_http_response(kind, result);
        let _ = write_http_response_for_request(&mut stream, &request, &response, false);
        http_metrics.closed();
    }
}

struct DaemonGeodataUpdateWorkerHooks;

impl control_api::geodata::ProductGeodataUpdateWorkerHooks for DaemonGeodataUpdateWorkerHooks {
    fn worker_started(&self) -> Box<dyn control_api::geodata::ProductGeodataUpdateWorker> {
        Box::new(DaemonGeodataUpdateWorker {
            inner: allocator_register_reclaim_worker(AllocatorWorkerKind::ControlAux),
        })
    }

    fn job_started(&self) -> Option<Box<dyn Send>> {
        Some(Box::new(allocator_reclaim_busy(
            AllocatorReclaimBusyKind::Geodata,
        )))
    }
}

struct DaemonGeodataUpdateWorker {
    inner: AllocatorReclaimWorker,
}

impl control_api::geodata::ProductGeodataUpdateWorker for DaemonGeodataUpdateWorker {
    fn poll(&mut self) {
        self.inner.poll();
    }
}

pub(in crate::daed_product) fn start_for_app(
    http_config: ProductHttpWorkerConfig,
    app: &AppState,
) -> io::Result<Arc<ProductGeodataUpdateRuntime>> {
    let context = ProductGeodataUpdateContext::from_app(app);
    let config =
        control_api::geodata::ProductGeodataUpdateRuntimeConfig::from_http_config(http_config);
    control_api::geodata::ProductGeodataUpdateRuntime::start(
        config,
        context,
        Arc::clone(&app.geodata_updates),
        Arc::new(DaemonGeodataUpdateWorkerHooks),
    )
}

pub(in crate::daed_product) fn submit_update_job(
    runtime: &ProductGeodataUpdateRuntime,
    kind: GeodataKind,
    stream: TcpStream,
    request: HttpRequest,
    http_metrics: Arc<ProductHttpMetrics>,
) -> Result<
    (),
    Box<control_api::geodata::ProductGeodataUpdateSubmissionError<DaemonGeodataUpdateJob>>,
> {
    runtime.submit(
        kind,
        DaemonGeodataUpdateJob {
            stream,
            request,
            kind,
            http_metrics,
        },
    )
}

pub(in crate::daed_product) fn geodata_submission_rejection(
    rejection: control_api::geodata::ProductGeodataUpdateSubmissionError<DaemonGeodataUpdateJob>,
) -> (TcpStream, HttpRequest, HttpResponse) {
    let DaemonGeodataUpdateJob {
        stream,
        request,
        kind,
        http_metrics,
    } = rejection.job;
    http_metrics.closed();
    let (status, message) = match rejection.reason {
        control_api::geodata::ProductGeodataUpdateSubmissionReason::Unavailable => {
            (503, "geodata update runtime is unavailable")
        }
        control_api::geodata::ProductGeodataUpdateSubmissionReason::SameKind => {
            (409, "geodata update is already in progress")
        }
        control_api::geodata::ProductGeodataUpdateSubmissionReason::Capacity => {
            (503, "geodata update queue is full; retry later")
        }
    };
    (
        stream,
        request,
        if status == 409 {
            super::super::geodata_update_http_response(
                kind,
                Err(io::Error::new(io::ErrorKind::WouldBlock, message)),
            )
        } else {
            HttpResponse::json(status, json!({"error": message}))
        },
    )
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/geodata/update_runtime/helpers.rs"]
mod test_helpers;
#[cfg(test)]
use self::test_helpers::start_with_config;
