use super::*;

// Only the resolver still has a JSON boundary. Do not let unrelated nested
// diagnostic keys override the authoritative actor/forwarder outcome.
pub(super) fn forwarder_mode(report: &Value) -> CleanupMode {
    let parent = CleanupMode::from_report(report);
    match report.get("directUdpActors") {
        Some(actors) => parent.max(CleanupMode::from_report(actors)),
        None => parent,
    }
}

#[derive(Default)]
pub(super) struct CleanupCounts {
    pub(super) count: u64,
    pub(super) failures: u64,
    pub(super) forced: u64,
    pub(super) degraded: u64,
}

impl CleanupCounts {
    pub(super) fn record(&mut self, mode: CleanupMode) {
        self.count = self.count.saturating_add(1);
        let counter = match mode {
            CleanupMode::Graceful => return,
            CleanupMode::Forced => &mut self.forced,
            CleanupMode::Degraded => &mut self.degraded,
            CleanupMode::Incomplete => &mut self.failures,
        };
        *counter = counter.saturating_add(1);
    }

    pub(super) fn mode(&self) -> CleanupMode {
        CleanupMode::from_results(self.failures == 0, self.forced != 0, self.degraded != 0)
    }
}

pub(super) struct GenerationCleanup {
    pub(super) generation_id: u64,
    pub(super) reload_generation: u64,
    pub(super) joined: usize,
    pub(super) count: usize,
    pub(super) dns: Option<DnsCleanup>,
    pub(super) reply: UdpReplyShutdown,
    pub(super) payload: lifecycle::UdpPayloadSample,
}

impl GenerationCleanup {
    pub(super) fn mode(&self) -> CleanupMode {
        CleanupMode::from_results(self.joined == self.count, false, false)
            .max(
                self.dns
                    .as_ref()
                    .map_or(CleanupMode::Graceful, DnsCleanup::mode),
            )
            .max(self.reply.mode())
    }

    // Normal retirement only consumes mode(). Preserve diagnostics for
    // outstanding joins drained at final shutdown, including earlier retirees.
    pub(super) fn into_report(self) -> Value {
        let mode = self.mode();
        let (fast, forwarders) = self.dns.map(DnsCleanup::into_reports).unwrap_or_else(|| {
            let detached = json!({"status":"pass","detached":true});
            (detached.clone(), detached)
        });
        let mut report = json!({
            "status":mode.status(),"safetyStatus":mode.status(),
            "graceful":mode.graceful(),"completionMode":mode.as_str(),
            "generation":self.reload_generation,"generationId":self.generation_id,
            "reloadGeneration":self.reload_generation,
            "queuedPayloadAdmissionScope":"resident-runtime-shared",
            "sessionShards":{
                "status":if self.joined == self.count {"pass"} else {"fail"},
                "shardCount":self.count,"joined":self.joined,"scope":"generation-partitions"
            },
        });
        report["queuedPayloadAdmission"] = self.payload.into_report();
        report["dnsFastPathDispatcher"] = fast;
        report["dnsForwarders"] = forwarders;
        report["replyDispatcher"] = self.reply.into_report();
        report
    }
}
