use super::*;

impl ResidentManualProbeHandle {
    pub fn reload_generation(&self) -> u64 {
        self.reload_generation
    }

    pub fn probe_concurrency(&self) -> usize {
        self.resource_config.manual_probe_concurrency.value()
    }

    pub fn probe_timeout(&self) -> Duration {
        self.resource_config.tcp_probe_timeout()
    }

    pub fn probe_node_latencies_without_group_update(&self, links: &[String]) -> Vec<Value> {
        let mut runtime =
            match ManualProbeRuntime::start(&self.resource_config, self.probe_concurrency()) {
                Ok(runtime) => runtime,
                Err(detail) => {
                    return manual_probe_setup_failure_snapshots(
                        links,
                        self.reload_generation,
                        &detail,
                    );
                }
            };
        let plans = self.manual_probe_index.plans_for_links(links);
        let snapshots = probe_resident_manual_latency_snapshots(
            runtime.runtime(),
            &plans,
            links,
            self.reload_generation,
            self.probe_concurrency(),
            ResidentTransportOwnerRegistries::new(
                self.hysteria2_owner_registry.clone(),
                self.tuic_owner_registry.clone(),
                self.juicity_owner_registry.clone(),
            )
            .with_anytls(self.anytls_owner_registry.clone()),
        );
        runtime.shutdown();
        snapshots
    }

    pub fn apply_latency_probe_snapshots_to_groups(&self, snapshots: &[Value]) {
        if self.groups.is_empty() || snapshots.is_empty() {
            return;
        }
        for snapshot in snapshots {
            if snapshot.get("admission").is_some() {
                continue;
            }
            if snapshot
                .get("reloadGeneration")
                .and_then(Value::as_u64)
                .is_some_and(|generation| generation != self.reload_generation)
            {
                continue;
            }
            let Some(link_hash) = latency_snapshot_link_hash(snapshot) else {
                continue;
            };
            let Some(links) = self.manual_probe_index.links_for_hash(link_hash) else {
                continue;
            };
            let checked_at = snapshot
                .get("checkedAtUnix")
                .and_then(Value::as_i64)
                .unwrap_or_else(unix_now_secs);
            if let Some(family_results) = snapshot.get("familyResults").and_then(Value::as_array) {
                for family_result in family_results {
                    let Some(network_type) = health_snapshot_network_type(family_result) else {
                        continue;
                    };
                    let Some(health_state) = family_result
                        .get("healthState")
                        .and_then(Value::as_str)
                        .and_then(dae_outbound_core::HealthState::parse)
                    else {
                        continue;
                    };
                    let latency_ms = family_result.get("latencyMs").and_then(Value::as_i64);
                    for link in &links {
                        for group in self.groups.iter() {
                            let _ = group.record_manual_health_state_for_link(
                                link,
                                network_type,
                                health_state,
                                latency_ms,
                                checked_at,
                            );
                        }
                    }
                }
                continue;
            }
            let latency_ms = latency_snapshot_group_latency_ms(snapshot);
            let Some(network_type) = latency_snapshot_group_network_type(snapshot) else {
                continue;
            };
            for link in &links {
                for group in self.groups.iter() {
                    let _ = group.record_manual_latency_result_for_link(
                        link,
                        network_type,
                        latency_ms,
                        checked_at,
                    );
                }
            }
        }
    }
}

pub(super) fn latency_snapshot_group_latency_ms(snapshot: &Value) -> Option<i64> {
    let latency_ms = snapshot.get("latencyMs").and_then(Value::as_i64);
    let alive = snapshot
        .get("alive")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| latency_ms.is_some());
    if alive { latency_ms } else { None }
}

pub(super) fn latency_snapshot_group_network_type(snapshot: &Value) -> Option<NetworkType> {
    health_snapshot_network_type(snapshot)
}

fn health_snapshot_network_type(snapshot: &Value) -> Option<NetworkType> {
    if let Some(dimension) = snapshot.get("networkDimension").and_then(Value::as_str) {
        return NetworkType::from_dimension_name(dimension);
    }
    let raw = snapshot.get("networkType").and_then(Value::as_str)?;
    [NetworkType::TCP4, NetworkType::TCP6]
        .into_iter()
        .find(|network_type| network_type.string_without_dns() == raw)
}

pub fn run_resident_manual_latency_probe_helper(
    config: &Config,
    links: &[String],
    reload_generation: u64,
    concurrency: usize,
) -> Vec<Value> {
    let mut execution =
        match ManualProbeExecution::start(config, links, reload_generation, concurrency) {
            Ok(execution) => execution,
            Err(detail) => {
                return manual_probe_setup_failure_snapshots(links, reload_generation, &detail);
            }
        };
    let snapshots = probe_resident_manual_latency_snapshots(
        execution.runtime(),
        execution.plans(),
        links,
        reload_generation,
        concurrency,
        execution.registries(),
    );
    let _ = execution.shutdown();
    snapshots
}

pub fn run_resident_manual_latency_probe_helper_streaming<F>(
    config: &Config,
    links: &[String],
    reload_generation: u64,
    concurrency: usize,
    mut on_snapshot: F,
) -> Result<(), String>
where
    F: FnMut(Value) -> Result<(), String>,
{
    let mut execution = ManualProbeExecution::start(config, links, reload_generation, concurrency)?;
    let result = probe_resident_manual_latency_snapshots_streaming(
        execution.runtime(),
        execution.plans(),
        links,
        reload_generation,
        concurrency,
        execution.registries(),
        &mut on_snapshot,
    );
    let shutdown = execution.shutdown();
    result.and(shutdown)
}

fn manual_probe_setup_failure_snapshots(
    links: &[String],
    reload_generation: u64,
    detail: &str,
) -> Vec<Value> {
    let checked_at = unix_now_secs();
    preferred_latency_snapshots(links.iter().filter(|link| !link.is_empty()).map(|link| {
        manual_probe_unavailable_snapshot(
            link,
            "native outbound probe runtime unavailable",
            detail,
            checked_at,
            reload_generation,
        )
    }))
}

fn probe_resident_manual_latency_snapshots(
    runtime: &tokio::runtime::Runtime,
    manual_probe_plans: &BTreeMap<String, Result<plan::ResidentProxyProbePlan, String>>,
    links: &[String],
    reload_generation: u64,
    concurrency: usize,
    owners: ResidentTransportOwnerRegistries,
) -> Vec<Value> {
    if links.is_empty() {
        return Vec::new();
    }
    let requested = links
        .iter()
        .filter(|link| !link.is_empty())
        .cloned()
        .collect::<HashSet<_>>();
    if requested.is_empty() {
        return Vec::new();
    }

    let checked_at = unix_now_secs();
    let mut snapshots = Vec::new();
    let mut tasks = Vec::new();
    for link in requested {
        match manual_probe_plans.get(&link) {
            Some(Ok(candidate)) => tasks.push(candidate.clone()),
            Some(Err(err)) => snapshots.push(manual_probe_unavailable_snapshot(
                &link,
                "native outbound probe not admitted for this node",
                err,
                checked_at,
                reload_generation,
            )),
            None => snapshots.push(manual_probe_unavailable_snapshot(
                &link,
                "node is not present in the current runtime config",
                "materialize/reload runtime before testing this node",
                checked_at,
                reload_generation,
            )),
        }
    }

    if tasks.is_empty() {
        return preferred_latency_snapshots(snapshots);
    }

    let mut task_queue = std::collections::VecDeque::from(tasks);
    let mut task_snapshots = runtime.block_on(async {
        let mut values = Vec::new();
        let mut handles = tokio::task::JoinSet::new();
        fill_manual_probe_join_set(
            &mut handles,
            &mut task_queue,
            concurrency,
            reload_generation,
            owners.clone(),
        );
        while let Some(result) = handles.join_next().await {
            if let Ok(value) = result {
                values.push(value);
            }
            fill_manual_probe_join_set(
                &mut handles,
                &mut task_queue,
                concurrency,
                reload_generation,
                owners.clone(),
            );
        }
        values
    });
    snapshots.append(&mut task_snapshots);
    preferred_latency_snapshots(snapshots)
}

fn probe_resident_manual_latency_snapshots_streaming<F>(
    runtime: &tokio::runtime::Runtime,
    manual_probe_plans: &BTreeMap<String, Result<plan::ResidentProxyProbePlan, String>>,
    links: &[String],
    reload_generation: u64,
    concurrency: usize,
    owners: ResidentTransportOwnerRegistries,
    on_snapshot: &mut F,
) -> Result<(), String>
where
    F: FnMut(Value) -> Result<(), String>,
{
    if links.is_empty() {
        return Ok(());
    }
    let requested = links
        .iter()
        .filter(|link| !link.is_empty())
        .cloned()
        .collect::<HashSet<_>>();
    if requested.is_empty() {
        return Ok(());
    }

    let checked_at = unix_now_secs();
    let mut tasks = Vec::new();
    for link in requested {
        match manual_probe_plans.get(&link) {
            Some(Ok(candidate)) => tasks.push(candidate.clone()),
            Some(Err(err)) => on_snapshot(manual_probe_unavailable_snapshot(
                &link,
                "native outbound probe not admitted for this node",
                err,
                checked_at,
                reload_generation,
            ))?,
            None => on_snapshot(manual_probe_unavailable_snapshot(
                &link,
                "node is not present in the current runtime config",
                "materialize/reload runtime before testing this node",
                checked_at,
                reload_generation,
            ))?,
        }
    }

    if tasks.is_empty() {
        return Ok(());
    }

    let mut task_queue = std::collections::VecDeque::from(tasks);
    runtime.block_on(async {
        let mut handles = tokio::task::JoinSet::new();
        fill_manual_probe_join_set(
            &mut handles,
            &mut task_queue,
            concurrency,
            reload_generation,
            owners.clone(),
        );
        while let Some(result) = handles.join_next().await {
            if let Ok(value) = result {
                on_snapshot(value)?;
            }
            fill_manual_probe_join_set(
                &mut handles,
                &mut task_queue,
                concurrency,
                reload_generation,
                owners.clone(),
            );
        }
        Ok::<(), String>(())
    })?;
    Ok(())
}

fn fill_manual_probe_join_set(
    handles: &mut tokio::task::JoinSet<Value>,
    task_queue: &mut std::collections::VecDeque<plan::ResidentProxyProbePlan>,
    concurrency: usize,
    reload_generation: u64,
    owners: ResidentTransportOwnerRegistries,
) {
    let concurrency = concurrency.max(1);
    while handles.len() < concurrency {
        let Some(candidate) = task_queue.pop_front() else {
            break;
        };
        let owners = owners.clone();
        handles.spawn(async move {
            probe_resident_candidate_manual_latency_snapshot(
                candidate,
                reload_generation,
                owners.hysteria2(),
                owners.tuic(),
                owners.juicity(),
                owners.anytls(),
            )
            .await
        });
    }
}
