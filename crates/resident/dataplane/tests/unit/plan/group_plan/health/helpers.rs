use super::*;

impl ResidentProxyGroupPlan {
    pub(crate) fn latency_snapshots(&self) -> Vec<ResidentProxyLatencySnapshot> {
        let Ok(selector) = self.selector.read() else {
            return Vec::new();
        };
        let network_types = self.tcp_check_network_types();
        self.candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                let snapshot = selector
                    .dialers
                    .get(index)
                    .map(|dialer| {
                        preferred_resident_tcp_latency_snapshot_state(dialer, &network_types)
                    })
                    .unwrap_or(ResidentDialerLatencySnapshotState {
                        network_type: NetworkType::TCP4,
                        latency_ms: 0,
                        alive: false,
                        checked_at_unix: 0,
                        ok: false,
                        health_state: HealthState::Unknown,
                        last_success_at_unix: 0,
                        last_failure_at_unix: 0,
                        last_unknown_at_unix: 0,
                    });
                ResidentProxyLatencySnapshot {
                    generation: 0,
                    obs_seq: 0,
                    group: self.group_name.clone(),
                    node_tag: candidate.binding.plan().node_tag.clone(),
                    graph_id: candidate.binding.plan().graph_id.clone(),
                    link_hash: candidate.link_hash.clone(),
                    execution_identity: candidate.execution_identity.clone(),
                    redacted_link_source: candidate.redacted_link_source.clone(),
                    network_type: snapshot.network_type,
                    latency_ms: snapshot.ok.then_some(snapshot.latency_ms),
                    alive: snapshot.ok && snapshot.alive,
                    checked_at_unix: snapshot.checked_at_unix,
                    message: resident_latency_message(
                        snapshot.ok,
                        snapshot.alive,
                        snapshot.latency_ms,
                    ),
                    health_state: snapshot.health_state,
                    last_success_at_unix: snapshot.last_success_at_unix,
                    last_failure_at_unix: snapshot.last_failure_at_unix,
                    last_unknown_at_unix: snapshot.last_unknown_at_unix,
                    target_identity: self.health_target_identity(snapshot.network_type),
                }
            })
            .collect()
    }

    pub(crate) fn record_check_result(
        &self,
        node_tag: &str,
        network_type: NetworkType,
        latency_ms: Option<i64>,
        checked_at_unix: i64,
    ) -> Result<(), String> {
        let Some(index) = self.candidate_index_by_node_tag.get(node_tag).copied() else {
            return Err(format!(
                "resident dataplane group {} has no admitted candidate named {node_tag}",
                self.group_name
            ));
        };
        self.selector
            .write()
            .map_err(|_| {
                format!(
                    "resident dataplane group {} selector lock is poisoned",
                    self.group_name
                )
            })?
            .record_check_result(index, network_type, latency_ms, checked_at_unix);
        Ok(())
    }
}

impl ResidentProxyGroupPlan {
    pub(crate) fn record_health_state(
        &self,
        node_tag: &str,
        network_type: NetworkType,
        health_state: HealthState,
        latency_ms: Option<i64>,
        checked_at_unix: i64,
    ) -> Result<(), String> {
        let candidate = self
            .probe_candidates
            .iter()
            .find(|c| c.node_tag.as_str() == node_tag)
            .ok_or("unknown candidate")?;
        self.commit_health(
            self.dispatch_health(candidate, network_type),
            network_type,
            health_state,
            latency_ms,
            checked_at_unix,
            &crate::ResidentStopSignal::shared(),
        )
    }
}
