use super::*;

async fn shutdown_dns_forwarder_entry(
    entry: ResidentDnsForwarderEntryKind,
    deadline: time::Instant,
) -> Value {
    match entry {
        ResidentDnsForwarderEntryKind::Quic(forwarder) => {
            super::super::quic::shutdown_cached_dns_quic(forwarder, deadline).await
        }
        ResidentDnsForwarderEntryKind::ProxyQuic(forwarder) => {
            super::super::quic::shutdown_cached_proxy_dns_quic(forwarder, deadline).await
        }
        ResidentDnsForwarderEntryKind::ProxyH3(forwarder) => {
            super::super::h3::shutdown_cached_proxy_dns_h3(forwarder, deadline).await
        }
        ResidentDnsForwarderEntryKind::H3(forwarder) => {
            super::super::h3::shutdown_cached_dns_h3(forwarder, deadline).await
        }
        ResidentDnsForwarderEntryKind::ProxyUdp(forwarder) => {
            let report = forwarder.shutdown(deadline).await;
            json!({
                "status": report["status"].clone(),
                "transport": "proxied-udp",
                "owner": report,
            })
        }
        ResidentDnsForwarderEntryKind::Udp(_) => json!({
            "status": "pass",
            "transport": "udp",
            "cleanup": "shared actor executor",
        }),
        ResidentDnsForwarderEntryKind::Tcp(forwarder) => {
            shutdown_dns_tcp_forwarder(forwarder, deadline).await
        }
        ResidentDnsForwarderEntryKind::Tls(forwarder) => {
            shutdown_dns_tls_forwarder(forwarder, deadline).await
        }
        ResidentDnsForwarderEntryKind::Https(forwarder) => {
            shutdown_dns_https_forwarder(forwarder, deadline).await
        }
    }
}

pub(in super::super) async fn shutdown_dns_tcp_forwarder(
    forwarder: Arc<ResidentDnsTcpForwarder>,
    deadline: time::Instant,
) -> Value {
    forwarder
        .closing
        .store(true, std::sync::atomic::Ordering::Release);
    // Closing is published before taking the install/reap lock. Keep all
    // handles here even if the shutdown future itself is cancelled.
    let mut connection_count = 0;
    let mut connections_joined = 0;
    let connections_locked = match time::timeout_at(deadline, forwarder.connections.lock()).await {
        Ok(mut connections) => {
            connection_count = connections.len();
            for connection in connections.iter() {
                connection.handle.close();
            }
            while let Some(connection) = connections.last_mut() {
                match time::timeout_at(deadline, &mut connection.task).await {
                    Ok(result) => {
                        if matches!(result, Ok(Err(_)))
                            || result.is_err_and(|error| !error.is_cancelled())
                        {
                            forwarder
                                .task_failures
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        connections.pop();
                        connections_joined += 1;
                    }
                    Err(_) => {
                        for connection in connections.iter() {
                            connection.task.abort();
                        }
                        break;
                    }
                }
            }
            true
        }
        Err(_) => false,
    };
    json!({
        "status": if connections_locked && connections_joined == connection_count { "pass" } else { "fail" },
        "transport": "tcp",
        "connectionsLocked": connections_locked,
        "connections": connection_count,
        "connectionsJoined": connections_joined,
        "connectionFailures": forwarder.task_failures.load(std::sync::atomic::Ordering::Relaxed),
    })
}

async fn shutdown_dns_tls_forwarder(
    forwarder: Arc<ResidentDnsTlsForwarder>,
    deadline: time::Instant,
) -> Value {
    forwarder.permits.close();
    let idle_cleared = match time::timeout_at(deadline, forwarder.idle.lock()).await {
        Ok(mut idle) => {
            idle.clear();
            true
        }
        Err(_) => false,
    };
    let streams_released =
        wait_for_dns_forwarder_permits(&forwarder.permits, DNS_STREAM_POOL_MAX_STREAMS, deadline)
            .await;
    json!({
        "status": if idle_cleared && streams_released { "pass" } else { "fail" },
        "transport": "tls",
        "idleCleared": idle_cleared,
        "streamsReleased": streams_released,
    })
}

pub async fn shutdown_dns_https_forwarder(
    forwarder: Arc<ResidentDnsHttpsForwarder>,
    deadline: time::Instant,
) -> Value {
    forwarder.http1_permits.close();
    forwarder.h2_permits.close();
    let http1_idle_cleared = match time::timeout_at(deadline, forwarder.http1_idle.lock()).await {
        Ok(mut idle) => {
            idle.clear();
            true
        }
        Err(_) => false,
    };
    let (h2_lock_acquired, h2_driver_joined, h2_driver_failures) =
        match time::timeout_at(deadline, forwarder.h2.lock()).await {
            Ok(mut h2) => {
                h2.current.take();
                h2.drivers.abort_all();
                while !h2.drivers.is_empty() {
                    match time::timeout_at(deadline, h2.drivers.join_next()).await {
                        Ok(Some(Ok(Err(_)))) => h2.driver_failures += 1,
                        Ok(Some(Err(error))) if !error.is_cancelled() => h2.driver_failures += 1,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                (true, h2.drivers.is_empty(), h2.driver_failures)
            }
            Err(_) => (false, false, 0),
        };
    let http1_released = wait_for_dns_forwarder_permits(
        &forwarder.http1_permits,
        DNS_STREAM_POOL_MAX_STREAMS,
        deadline,
    )
    .await;
    let h2_released = wait_for_dns_forwarder_permits(
        &forwarder.h2_permits,
        DNS_MULTIPLEX_MAX_CONCURRENT_STREAMS,
        deadline,
    )
    .await;
    json!({
        "status": if http1_idle_cleared
            && h2_lock_acquired
            && h2_driver_joined
            && http1_released
            && h2_released
        {
            "pass"
        } else {
            "fail"
        },
        "transport": "https",
        "http1IdleCleared": http1_idle_cleared,
        "http1StreamsReleased": http1_released,
        "h2StreamsReleased": h2_released,
        "h2LockAcquired": h2_lock_acquired,
        "h2DriverJoined": h2_driver_joined,
        "h2DriverFailures": h2_driver_failures,
    })
}

async fn wait_for_dns_forwarder_permits(
    permits: &Semaphore,
    capacity: usize,
    deadline: time::Instant,
) -> bool {
    while permits.available_permits() < capacity {
        let now = time::Instant::now();
        if now >= deadline {
            return false;
        }
        time::sleep_until((now + std::time::Duration::from_millis(1)).min(deadline)).await;
    }
    true
}

impl ResidentDnsForwarderCache {
    pub async fn shutdown(&self, deadline: time::Instant) -> Value {
        if self.closing.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return json!({
                "status": "pass",
                "generation": self.udp_runtime.generation,
                "alreadyClosed": true,
            });
        }
        let mut recovered_locks = Vec::new();
        let (entries, retired, health_entries, health_retired) = {
            // Poison still rejects new work, but must not strand owned tasks.
            // Drain the registries without trusting their LRU bookkeeping.
            let mut state = self.state.lock().unwrap_or_else(|poisoned| {
                recovered_locks.push("forwarder cache");
                poisoned.into_inner()
            });
            let mut health_state = self.health_state.lock().unwrap_or_else(|poisoned| {
                recovered_locks.push("health forwarder cache");
                poisoned.into_inner()
            });
            state.lru.clear();
            health_state.lru.clear();
            (
                std::mem::take(&mut state.entries),
                std::mem::take(&mut state.retired),
                std::mem::take(&mut health_state.entries),
                std::mem::take(&mut health_state.retired),
            )
        };
        let entry_count = entries.len();
        let health_entry_count = health_entries.len();
        for entry in health_entries.values() {
            self.metrics.proxy_dns_health_forwarder_closed();
            if let Some(close) = entry.health_close.as_ref() {
                close.finish(false);
            }
        }
        let mut forwarders = Vec::with_capacity(
            entry_count
                .saturating_add(retired.len())
                .saturating_add(health_entry_count)
                .saturating_add(health_retired.len()),
        );
        for entry in entries.into_values() {
            forwarders.push((entry.kind, entry.owner_observation, false));
        }
        for entry in health_entries.into_values() {
            forwarders.push((entry.kind, entry.owner_observation, false));
        }
        for retired in retired {
            if let Some((kind, owner_observation)) = retired.upgrade() {
                forwarders.push((kind, owner_observation, true));
            }
        }
        for retired in health_retired {
            if let Some((kind, owner_observation)) = retired.upgrade() {
                forwarders.push((kind, owner_observation, true));
            }
        }
        let retired_count = forwarders.iter().filter(|(_, _, retired)| *retired).count();
        let mut forwarder_reports = Vec::with_capacity(forwarders.len());
        let mut releasable_owners = Vec::with_capacity(forwarders.len());
        for (kind, owner_observation, retired) in forwarders {
            let uses_shared_udp_executor = matches!(kind, ResidentDnsForwarderEntryKind::Udp(_));
            let mut report = shutdown_dns_forwarder_entry(kind, deadline).await;
            if let Some(report) = report.as_object_mut() {
                report.insert("retired".to_owned(), Value::Bool(retired));
            }
            if report["status"].as_str() == Some("pass")
                && let Some(owner_observation) = owner_observation
            {
                releasable_owners.push((owner_observation, uses_shared_udp_executor));
            }
            forwarder_reports.push(report);
        }
        let direct_report = self.udp_executor.shutdown(deadline).await;
        let direct_udp_closed = direct_report["status"].as_str() == Some("pass");
        for (owner, uses_shared_udp_executor) in releasable_owners {
            if !uses_shared_udp_executor || direct_udp_closed {
                owner.release();
            }
        }
        let failed = forwarder_reports
            .iter()
            .filter(|report| report["status"].as_str() != Some("pass"))
            .count();
        json!({
            "status": if failed == 0 && direct_report["status"].as_str() == Some("pass") {
                "pass"
            } else {
                "fail"
            },
            "generation": self.udp_runtime.generation,
            "entriesClosed": entry_count,
            "healthEntriesClosed": health_entry_count,
            "retiredOwnersClosed": retired_count,
            "forwardersFailed": failed,
            "recoveredPoisonedLocks": recovered_locks,
            "forwarders": forwarder_reports,
            "directUdpActors": direct_report,
        })
    }
}
