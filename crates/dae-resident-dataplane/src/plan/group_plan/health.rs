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

    #[cfg(test)]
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

    #[cfg(test)]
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

    pub(crate) fn record_health_state(
        &self,
        node_tag: &str,
        network_type: NetworkType,
        health_state: HealthState,
        latency_ms: Option<i64>,
        checked_at_unix: i64,
    ) -> Result<(), String> {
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
        record_selector_health_state(
            &mut selector,
            index,
            network_type,
            health_state,
            latency_ms,
            checked_at_unix,
        )
        .map_err(|err| format!("resident dataplane group {} {err}", self.group_name))?;
        drop(selector);
        self.health_bootstrap.observe(index, health_state);
        Ok(())
    }

    pub(crate) fn record_manual_latency_result_for_link(
        &self,
        link: &str,
        network_type: NetworkType,
        latency_ms: Option<i64>,
        checked_at_unix: i64,
    ) -> Result<usize, String> {
        self.record_manual_health_state_for_link(
            link,
            network_type,
            if latency_ms.is_some() {
                HealthState::Alive
            } else {
                HealthState::Dead
            },
            latency_ms,
            checked_at_unix,
        )
    }

    pub(crate) fn record_manual_health_state_for_link(
        &self,
        link: &str,
        network_type: NetworkType,
        health_state: HealthState,
        latency_ms: Option<i64>,
        checked_at_unix: i64,
    ) -> Result<usize, String> {
        let indexes = self
            .candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| (candidate.link.as_ref() == link).then_some(index))
            .collect::<Vec<_>>();
        if indexes.is_empty() {
            return Ok(0);
        }
        let mut selector = self.selector.write().map_err(|_| {
            format!(
                "resident dataplane group {} selector lock is poisoned",
                self.group_name
            )
        })?;
        for index in &indexes {
            record_selector_health_state(
                &mut selector,
                *index,
                network_type,
                health_state,
                latency_ms,
                checked_at_unix,
            )
            .map_err(|err| format!("resident dataplane group {} {err}", self.group_name))?;
            self.health_bootstrap.observe(*index, health_state);
        }
        Ok(indexes.len())
    }

    pub(crate) fn apply_health_seed_snapshot(&self, snapshot: &Value) -> Result<usize, String> {
        if !self.group_policy.needs_alive_state() {
            return Ok(0);
        }
        let execution_identity = snapshot
            .get("executionIdentity")
            .and_then(Value::as_str)
            .filter(|identity| !identity.is_empty());
        let legacy_link_hash =
            latency_seed_snapshot_link_hash(snapshot).filter(|identity| !identity.is_empty());
        if execution_identity.is_none() && legacy_link_hash.is_none() {
            return Ok(0);
        }
        let Some(network_type) = health_seed_snapshot_network_type(snapshot) else {
            return Ok(0);
        };
        let checked_at_unix = snapshot
            .get("checkedAtUnix")
            .and_then(Value::as_i64)
            .filter(|value| *value > 0)
            .unwrap_or(0);
        if snapshot.get("seedSource").and_then(Value::as_str) == Some("database")
            && !self.database_health_seed_is_fresh(checked_at_unix)
        {
            return Ok(0);
        }
        if let Some(target_identity) = snapshot.get("targetIdentity").and_then(Value::as_str)
            && self.health_target_identity(network_type).as_deref() != Some(target_identity)
        {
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
                let matches = execution_identity
                    .map(|identity| candidate.execution_identity == identity)
                    .unwrap_or_else(|| {
                        legacy_link_hash
                            .map(|identity| candidate.link_hash == identity)
                            .unwrap_or(false)
                    });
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
            selector.restore_health_snapshot(*index, network_type, restored);
            self.health_bootstrap.observe(*index, health_state);
        }
        Ok(indexes.len())
    }

    fn database_health_seed_is_fresh(&self, checked_at_unix: i64) -> bool {
        if checked_at_unix <= 0 || self.check_interval.is_zero() {
            return false;
        }
        let ttl_seconds = self
            .check_interval
            .saturating_mul(RESIDENT_HEALTH_DATABASE_SEED_TTL_INTERVALS)
            .as_secs()
            .min(i64::MAX as u64) as i64;
        resident_group_now_secs().saturating_sub(checked_at_unix) <= ttl_seconds
    }
}
