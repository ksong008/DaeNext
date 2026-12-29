use super::*;

pub(super) struct ResidentUdpDnsRuntime {
    plan: ResidentDnsDispatcher,
    dispatcher: ResidentDnsFastPathDispatcher,
    pub(super) handle: ResidentDnsFastPathHandle,
}

impl ResidentUdpDnsRuntime {
    pub(super) fn start(
        plan: ResidentDnsDispatcher,
        udp_reply: UdpReplyHandle,
        metrics: Arc<ResidentDataplaneMetrics>,
        concurrency: usize,
        queue_depth: usize,
        log: crate::dns_listener::TransparentDnsLog,
    ) -> Self {
        let dispatcher = ResidentDnsFastPathDispatcher::start(
            plan.clone(),
            udp_reply,
            metrics,
            concurrency,
            queue_depth,
            log,
        );
        let handle = dispatcher.handle();
        Self {
            plan,
            dispatcher,
            handle,
        }
    }

    pub(super) async fn shutdown(self, deadline: time::Instant) -> DnsCleanup {
        let Self {
            plan,
            dispatcher,
            handle,
        } = self;
        drop(handle);
        let (fast, forwarders) = tokio::join!(
            dispatcher.shutdown(deadline),
            plan.close_unleased_forwarders(deadline),
        );
        DnsCleanup { fast, forwarders }
    }
}

pub(super) struct DnsCleanup {
    fast: ResidentOwnedTaskShutdown<usize>,
    forwarders: Option<Value>,
}

impl DnsCleanup {
    pub(super) fn mode(&self) -> CleanupMode {
        CleanupMode::from_results(self.fast.completed_safely(), self.fast.forced, false).max(
            self.forwarders
                .as_ref()
                .map_or(CleanupMode::Graceful, forwarder_mode),
        )
    }

    pub(super) fn into_reports(self) -> (Value, Value) {
        let shutdown = self.fast;
        let fast = json!({
            "status": shutdown.status(),
            "safetyStatus": shutdown.safety_status(),
            "graceful": shutdown.graceful(),
            "completionMode": shutdown.completion_mode(),
            "completed": shutdown.output,
            "taskJoined": shutdown.joined,
            "taskForced": shutdown.forced,
            "taskCancelled": shutdown.cancelled,
            "taskPanicked": shutdown.panicked,
            "joinError": shutdown.error,
        });
        (
            fast,
            self.forwarders
                .unwrap_or_else(ResidentDnsDispatcher::leased_forwarder_report),
        )
    }
}
