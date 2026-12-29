use super::*;

impl ResidentProxyGroupPlan {
    pub(crate) fn needs_background_checks(&self) -> bool {
        self.group_policy.needs_alive_state()
    }

    pub(crate) fn begin_health_bootstrap(&self) {
        self.health_bootstrap.begin();
    }

    pub(crate) fn complete_health_bootstrap(&self, cancelled: bool) {
        self.health_bootstrap.complete(cancelled);
    }

    #[cfg(test)]
    pub(crate) fn health_bootstrap_snapshot_json(&self) -> Value {
        self.health_bootstrap.snapshot_json()
    }

    pub(crate) fn check_interval(&self) -> Duration {
        self.check_interval
    }

    pub(crate) fn try_begin_resuscitation(&self, network_type: NetworkType) -> bool {
        if !self.group_policy.needs_alive_state() {
            return false;
        }
        let now_ms = resident_group_resuscitation_now_ms();
        let interval = (self.check_interval / RESIDENT_GROUP_RESUSCITATION_INTERVAL_DIVISOR).clamp(
            RESIDENT_GROUP_RESUSCITATION_MIN_INTERVAL,
            RESIDENT_GROUP_RESUSCITATION_MAX_INTERVAL,
        );
        let interval_ms = interval.as_millis().min(i64::MAX as u128) as i64;
        let Some(last_resuscitation) = self
            .resuscitation_last_unix_ms
            .get(network_type.collection_index())
        else {
            return false;
        };
        let mut last_ms = last_resuscitation.load(Ordering::Relaxed);
        loop {
            if now_ms.saturating_sub(last_ms) < interval_ms {
                return false;
            }
            match last_resuscitation.compare_exchange(
                last_ms,
                now_ms,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(value) => last_ms = value,
            }
        }
    }

    pub(crate) fn probe_candidates(&self) -> Arc<[ResidentProxyProbePlan]> {
        Arc::clone(&self.probe_candidates)
    }

    pub(crate) fn health_state_snapshots(&self) -> Vec<ResidentProxyLatencySnapshot> {
        let Ok(selector) = self.selector.read() else {
            return Vec::new();
        };
        let network_types = [
            NetworkType::TCP4,
            NetworkType::TCP6,
            NetworkType::DNS_TCP4,
            NetworkType::DNS_TCP6,
            NetworkType::DNS_UDP4,
            NetworkType::DNS_UDP6,
            NetworkType::DATA_UDP4,
            NetworkType::DATA_UDP6,
        ];
        self.candidates
            .iter()
            .enumerate()
            .flat_map(|(index, candidate)| {
                let Some(dialer) = selector.dialers.get(index) else {
                    return Vec::new();
                };
                network_types
                    .into_iter()
                    .filter(|network_type| dialer.collection(*network_type).is_some())
                    .map(|network_type| {
                        let snapshot =
                            ResidentDialerLatencySnapshotState::from_dialer(dialer, network_type);
                        ResidentProxyLatencySnapshot {
                            generation: self.health_generation,
                            group: self.group_name.clone(),
                            obs_seq: self
                                .observation_slot(index, network_type)
                                .load(Ordering::Relaxed),
                            node_tag: candidate.binding.plan().node_tag.clone(),
                            graph_id: candidate.binding.plan().graph_id.clone(),
                            link_hash: candidate.link_hash.clone(),
                            execution_identity: candidate.execution_identity.clone(),
                            redacted_link_source: candidate.redacted_link_source.clone(),
                            network_type,
                            latency_ms: snapshot.ok.then_some(snapshot.latency_ms),
                            alive: snapshot.alive,
                            checked_at_unix: snapshot.checked_at_unix,
                            message: snapshot.health_state.as_str().to_owned(),
                            health_state: snapshot.health_state,
                            last_success_at_unix: snapshot.last_success_at_unix,
                            last_failure_at_unix: snapshot.last_failure_at_unix,
                            last_unknown_at_unix: snapshot.last_unknown_at_unix,
                            target_identity: self.health_target_identity(network_type),
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    pub(crate) fn health_target_identity(&self, network_type: NetworkType) -> Option<String> {
        if network_type == NetworkType::TCP4 || network_type == NetworkType::TCP6 {
            return Some(
                self.probe_profile
                    .tcp_check
                    .identity(self.probe_profile.tcp_probe_timeout),
            );
        }
        if network_type == NetworkType::DNS_TCP4
            || network_type == NetworkType::DNS_TCP6
            || network_type == NetworkType::DNS_UDP4
            || network_type == NetworkType::DNS_UDP6
        {
            return Some(self.probe_profile.udp_check.identity());
        }
        None
    }

    fn observation_slot(&self, index: usize, network: NetworkType) -> &AtomicU64 {
        &self.observed[index * NETWORK_TYPE_COLLECTION_COUNT + network.collection_index()]
    }
    pub(crate) fn dispatch_health(
        &self,
        candidate: &ResidentProxyProbePlan,
        network: NetworkType,
    ) -> HealthObservation {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        HealthObservation {
            generation: self.health_generation,
            seq: NEXT.fetch_add(1, Ordering::Relaxed),
            node_tag: candidate.node_tag.clone(),
            execution: candidate.execution_identity.clone(),
            network,
            target: if matches!(network, NetworkType::TCP4 | NetworkType::TCP6) {
                candidate.tcp_check.identity(candidate.tcp_probe_timeout)
            } else {
                candidate.udp_check.identity()
            },
        }
    }

    pub(crate) fn commit_health(
        &self,
        obs: HealthObservation,
        network_type: NetworkType,
        health_state: HealthState,
        latency_ms: Option<i64>,
        checked_at_unix: i64,
        stop: &crate::SharedResidentStopSignal,
    ) -> Result<(), String> {
        let node_tag = obs.node_tag.as_str();
        let Some(index) = self.candidate_index_by_node_tag.get(node_tag).copied() else {
            return Err(format!(
                "resident dataplane group {} has no admitted candidate named {node_tag}",
                self.group_name
            ));
        };
        let mut selector = self.selector.write().map_err(|_| {
            format!(
                "resident dataplane group {} selector lock is poisoned",
                self.group_name
            )
        })?;
        let slot = self.observation_slot(index, network_type);
        if stop.load(Ordering::Acquire)
            || obs.generation != self.health_generation
            || obs.network != network_type
            || self.candidates[index].execution_identity != *obs.execution
            || self.health_target_identity(network_type).as_deref() != Some(obs.target.as_str())
            || obs.seq <= slot.load(Ordering::Relaxed)
        {
            return Err("stale or mismatched health observation".into());
        }
        let observed = selector.dialers.get(index).map(|dialer| {
            ResidentDialerLatencySnapshotState::from_dialer(dialer, network_type).health_state
        });
        record_selector_health_state(
            &mut selector,
            index,
            network_type,
            health_state,
            latency_ms,
            checked_at_unix,
        )
        .map_err(|err| format!("resident dataplane group {} {err}", self.group_name))?;
        slot.store(obs.seq, Ordering::Relaxed);
        self.health_bootstrap
            .observe_tcp(index, network_type, health_state);
        self.health_bootstrap.observe(index, health_state);
        drop(selector);
        // Never infer availability from an inconclusive or skipped probe.
        let _ = crate::health_scheduler::HEALTH_EVENTS.try_with(|(path, lock)| {
            use ::lifecycle::events::{
                EventContext, ResidentEventKind, ResidentEventMetadata, append_event_with_metadata,
            };
            let (kind, ctx) = match (observed, health_state) {
                (Some(HealthState::Alive), HealthState::Dead) => {
                    (ResidentEventKind::HealthTransition, EventContext::Unknown)
                }
                (Some(HealthState::Dead), HealthState::Alive) => {
                    (ResidentEventKind::HealthTransition, EventContext::Recovered)
                }
                _ => (ResidentEventKind::ProbeDetail, EventContext::Unknown),
            };
            append_event_with_metadata(
                path,
                lock,
                ResidentEventMetadata::new(kind).with_context(ctx),
                || {
                    serde_json::json!({
                        "event":kind.name(),"node_tag":node_tag,"outbound":self.group_name,
                        "network":network_type.dimension_name(),"latency_ms":latency_ms,
                        "previous":observed.map(|v|v.as_str()),"health_state":health_state.as_str()
                    })
                },
            );
        });
        Ok(())
    }

    pub(crate) fn apply_health_seed_snapshot(&self, snapshot: &Value) -> Result<usize, String> {
        if !self.group_policy.needs_alive_state() {
            return Ok(0);
        }
        if snapshot["seedSource"] != "runtime" || snapshot["group"] != self.group_name {
            return Ok(0);
        }
        let Some(execution_identity) = snapshot["executionIdentity"]
            .as_str()
            .filter(|s| !s.is_empty())
        else {
            return Ok(0);
        };
        let Some(network_type) = health_seed_snapshot_network_type(snapshot) else {
            return Ok(0);
        };
        let checked_at_unix = snapshot
            .get("checkedAtUnix")
            .and_then(Value::as_i64)
            .filter(|value| *value > 0)
            .unwrap_or(0);
        let Some(target) = self.health_target_identity(network_type) else {
            return Ok(0);
        };
        if checked_at_unix <= 0 || snapshot["targetIdentity"] != target {
            return Ok(0);
        }
        let health_state = snapshot
            .get("healthState")
            .and_then(Value::as_str)
            .and_then(HealthState::parse)
            .unwrap_or_else(|| {
                if snapshot
                    .get("alive")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| snapshot.get("latencyMs").and_then(Value::as_i64).is_some())
                {
                    HealthState::Alive
                } else {
                    HealthState::Dead
                }
            });
        let latency_ms = snapshot.get("latencyMs").and_then(Value::as_i64);
        if health_state == HealthState::Alive && latency_ms.is_none() {
            return Ok(0);
        }
        let indexes = self
            .candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                let matches = candidate.execution_identity == execution_identity;
                matches.then_some(index)
            })
            .collect::<Vec<_>>();
        if indexes.is_empty() {
            return Ok(0);
        }
        let restored = DialerHealthSnapshot {
            latency_ms,
            alive: match health_state {
                HealthState::Alive => true,
                HealthState::Dead | HealthState::Unavailable => false,
                HealthState::Unknown => snapshot
                    .get("alive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            },
            checked_at_unix,
            health_state,
            last_success_at_unix: snapshot
                .get("lastSuccessAtUnix")
                .and_then(Value::as_i64)
                .unwrap_or_else(|| {
                    if health_state == HealthState::Alive {
                        checked_at_unix
                    } else {
                        0
                    }
                }),
            last_failure_at_unix: snapshot
                .get("lastFailureAtUnix")
                .and_then(Value::as_i64)
                .unwrap_or_else(|| {
                    if health_state == HealthState::Dead {
                        checked_at_unix
                    } else {
                        0
                    }
                }),
            last_unknown_at_unix: snapshot
                .get("lastUnknownAtUnix")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        };
        let mut selector = self.selector.write().map_err(|_| {
            format!(
                "resident dataplane group {} selector lock is poisoned",
                self.group_name
            )
        })?;
        for index in &indexes {
            // Seeds are only used to initialize a new generation, never to overwrite an observation.
            if self
                .observation_slot(*index, network_type)
                .load(Ordering::Relaxed)
                != 0
            {
                continue;
            }
            selector.restore_health_snapshot(*index, network_type, restored);
            self.health_bootstrap.observe(*index, health_state);
        }
        Ok(indexes.len())
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/plan/group_plan/health/helpers.rs"]
mod test_helpers;
