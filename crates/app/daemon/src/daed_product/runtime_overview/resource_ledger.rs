use super::{AllocatorStatsSnapshot, ProcessMetrics, Value, json};

// Only the full diagnostic snapshot needs the resource breakdown.
#[cold]
pub(in crate::daed_product) fn total_resource_ledger_json(
    runtime: &Value,
    process: ProcessMetrics,
    allocator: Option<&AllocatorStatsSnapshot>,
    cgroup_memory: &Value,
) -> Value {
    let metrics = &runtime["residentDataplane"]["metrics"];
    let quic = &metrics["quicEndpoints"];
    let ebpf = &runtime["residentEbpf"];
    let map_capacity = runtime
        .pointer("/startupEvidence/mapCapacity")
        .and_then(Value::as_array)
        .map(|rows| rows.iter().map(map_capacity_row).collect::<Vec<_>>())
        .unwrap_or_default();
    let map_current_evidence_complete = !map_capacity.is_empty()
        && map_capacity.iter().all(|row| {
            row["status"].as_str() == Some("pass")
                && row["entries"].as_u64().is_some()
                && row["maxEntries"].as_u64().is_some()
        });
    let other_live_generations = quic["otherLiveGenerations"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    let generation_overlap_active = other_live_generations > 0
        || runtime
            .pointer("/cleanup/running")
            .and_then(Value::as_bool)
            .unwrap_or(false);

    let mut ledger = json!({
        "schema": "resident-total-resource-ledger",
        "schemaVersion": 1,
        "snapshotOnly": true,
        "process": {
            "rssBytes": process.rss_bytes.to_string(),
            "anonymousRssBytes": process.anonymous_rss_bytes.to_string(),
            "fileRssBytes": process.file_rss_bytes.to_string(),
            "vmDataBytes": process.vm_data_bytes.to_string(),
            "threads": process.thread_count,
        },
        "generationOverlap": {
            "active": generation_overlap_active,
            "runtimeGeneration": runtime["runtimeGeneration"],
            "otherLiveQuicGenerations": other_live_generations,
            "cleanupRunning": runtime["cleanup"]["running"],
        },
        "budget": {
            "runtimeProfile": metrics["resources"]["runtimeProfile"],
            "cgroupLimitFinite": cgroup_memory["maxBytes"].is_string(),
            "quicAdmissionEnforced": quic["admissionEnforced"],
            "mapCurrentEvidenceComplete": map_current_evidence_complete,
            "mapPeakEvidenceAvailable": false,
            "selectionPolicy": "profile-derived limits plus measured peak evidence; no host-specific constants",
        },
        "accounting": {
            "cgroupCurrentIncludesProcessAndKernel": true,
            "rssAllocatorMapAndCgroupMustNotBeSummed": true,
            "allocatorLiveIsNotAnonymousRss": true,
            "mapVmallocIsNotAllocatorResident": true,
            "dnsOwnerStateBytesAreALowerBound": true,
            "dnsQuicEndpointChargesAreReportedSeparately": true,
            "anytlsLogicalBufferBytesAreProfileCharges": true,
            "anytlsOwnerStateBytesAreALowerBound": true,
            "h2CarrierOwnerStateBytesAreALowerBound": true,
        },
        "ebpfMaps": {
            "profile": ebpf["mapProfile"],
            "profileSource": ebpf["mapProfileSource"],
            "currentEvidenceComplete": map_current_evidence_complete,
            "peakEntriesAvailable": false,
            "perMapMemlockAvailable": false,
            "globalVmallocSource": "cgroup.memory.stat.vmalloc",
            "udpStateInsertFailureTotal": ebpf["udpStateMetrics"]["insertFailureTotal"],
        },
    });
    ledger["ebpfMaps"]["capacitySnapshot"] = Value::Array(map_capacity);
    ledger["allocator"] = allocator.map(allocator_ledger_json).unwrap_or_else(|| {
        json!({
            "available": false,
            "source": "allocator-stats-unavailable",
        })
    });
    ledger["cgroup"] = select_fields(
        cgroup_memory,
        &[
            "available",
            "currentBytes",
            "peakBytes",
            "highBytes",
            "maxBytes",
            "usageRatio",
            "events",
        ],
    );
    ledger["cgroup"]["memoryStat"] = rename_fields(
        &cgroup_memory["stat"],
        &[
            ("anonBytes", "anon"),
            ("fileBytes", "file"),
            ("kernelBytes", "kernel"),
            ("vmallocBytes", "vmalloc"),
            ("socketBytes", "sock"),
            ("slabBytes", "slab"),
        ],
    );

    add_transport_metrics(&mut ledger, metrics, other_live_generations);
    ledger
}

fn add_transport_metrics(ledger: &mut Value, metrics: &Value, other_live_generations: usize) {
    let quic = &metrics["quicEndpoints"];
    ledger["quicEndpoints"] = select_fields(
        quic,
        &[
            "liveStates",
            "udpFds",
            "endpointDriverTasks",
            "chargedBytes",
            "allLive",
            "admission",
            "admissionEnforced",
        ],
    );
    ledger["quicEndpoints"]["currentGeneration"] = quic["generation"].clone();
    ledger["quicEndpoints"]["otherLiveGenerationCount"] = other_live_generations.into();
    ledger["hysteria2Owners"] = select_fields(
        &metrics["hysteria2Owners"],
        &[
            "activeOwners",
            "activeLogicalLeases",
            "activeUdpSessions",
            "currentUdpQueuedBytes",
            "budget",
        ],
    );
    ledger["anytlsOwners"] = select_fields(
        &metrics["anytlsOwners"],
        &[
            "mode",
            "concurrentLogicalMultiplexing",
            "registeredKeys",
            "registeredPhysicalSessions",
            "activePhysicalSessions",
            "idlePhysicalSessions",
            "activeLogicalStreams",
            "ownerStateBytesLowerBound",
            "ownerPaddingSchemeBytes",
            "currentLogicalBufferBytes",
            "highWaterLogicalBufferBytes",
            "admissionEnforced",
            "budget",
        ],
    );
    ledger["h2CarrierOwners"] = select_fields(
        &metrics["h2CarrierOwners"],
        &[
            "registeredKeys",
            "registeredBuildTasks",
            "registeredDriverTasks",
            "reservedPhysicalConnections",
            "highWaterReservedPhysicalConnections",
            "activePhysicalConnections",
            "highWaterPhysicalConnections",
            "activeLogicalStreams",
            "highWaterLogicalStreams",
            "activeBuilds",
            "ownerStateBytesLowerBound",
            "admissionEnforced",
            "shutdownTimedOut",
            "budget",
        ],
    );
    ledger["meekTransportOwners"] = select_fields(
        &metrics["meekTransportOwners"],
        &[
            "registeredKeys",
            "registeredBuildTasks",
            "reservedPhysicalConnections",
            "highWaterReservedPhysicalConnections",
            "activePhysicalConnections",
            "highWaterPhysicalConnections",
            "activeLeases",
            "highWaterLeases",
            "idlePhysicalConnections",
            "highWaterIdlePhysicalConnections",
            "activeBuilds",
            "ownerStateBytesLowerBound",
            "admissionEnforced",
            "shutdownTimedOut",
            "budget",
        ],
    );
    ledger["dnsTransportOwners"] = rename_fields(
        metrics,
        &[
            ("current", "dnsTransportOwnersCurrent"),
            ("maximum", "dnsTransportOwnersMaximum"),
            ("evictedCurrent", "dnsTransportOwnersEvictedCurrent"),
            ("evictedMaximum", "dnsTransportOwnersEvictedMaximum"),
            ("ownerStateBytesCurrent", "dnsTransportOwnerBytesCurrent"),
            ("ownerStateBytesMaximum", "dnsTransportOwnerBytesMaximum"),
        ],
    );
    ledger["proxyDnsUdpBuffers"] = rename_fields(
        metrics,
        &[
            ("queuedBytesCurrent", "proxyDnsUdpQueuedBytesCurrent"),
            (
                "pendingPayloadBytesCurrent",
                "proxyDnsUdpPendingBytesCurrent",
            ),
            (
                "pendingMetadataBytesCurrent",
                "proxyDnsUdpPendingMetadataBytesCurrent",
            ),
            (
                "pendingMetadataBytesMaximum",
                "proxyDnsUdpPendingMetadataBytesMaximum",
            ),
            ("responseBytesCurrent", "proxyDnsUdpResponseBytesCurrent"),
            ("responseBytesMaximum", "proxyDnsUdpResponseBytesMaximum"),
        ],
    );
}

// Project only the public fields. Preserve nulls for missing counters without
// cloning the whole owner tree or serializing nested values a second time.
fn select_fields(source: &Value, fields: &[&str]) -> Value {
    let mut result = serde_json::Map::new();
    for &key in fields {
        result.insert(key.to_owned(), source[key].clone());
    }
    Value::Object(result)
}

fn rename_fields(source: &Value, fields: &[(&str, &str)]) -> Value {
    let mut result = serde_json::Map::new();
    for &(name, key) in fields {
        result.insert(name.to_owned(), source[key].clone());
    }
    Value::Object(result)
}

fn allocator_ledger_json(stats: &AllocatorStatsSnapshot) -> Value {
    json!({
        "available": true,
        "source": "jemalloc-epoch-stats",
        "allocatedBytes": stats.allocated.to_string(),
        "activeBytes": stats.active.to_string(),
        "metadataBytes": stats.metadata.to_string(),
        "residentBytes": stats.resident.to_string(),
        "mappedBytes": stats.mapped.to_string(),
        "retainedBytes": stats.retained.to_string(),
        "mergedTcacheBytes": stats.merged_tcache.to_string(),
        "applicationLiveExcludingTcacheBytes": stats.application_live_excluding_tcache().to_string(),
        "activeMinusAllocatedBytes": stats.active_minus_allocated().to_string(),
        "residentMinusActiveBytes": stats.resident_minus_active().to_string(),
    })
}

fn map_capacity_row(row: &Value) -> Value {
    let mut summary = select_fields(
        &row["capacity"],
        &[
            "status",
            "mapType",
            "flags",
            "keySize",
            "valueSize",
            "maxEntries",
            "entries",
            "entriesExact",
            "entryCountMode",
            "usageRatio",
            "nearCapacity",
            "source",
        ],
    );
    summary["name"] = row["name"].clone();
    summary["id"] = row["id"].clone();
    summary["measurementBoundary"] = "resident-start capacity snapshot".into();
    summary
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_overview/resource_ledger.rs"]
mod tests;
