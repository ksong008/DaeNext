use super::*;

impl NativeEbpfRuntimeReadHandle {
    pub(in crate::production_runtime_owner) fn runtime_metrics(&self) -> Value {
        #[cfg(feature = "native-ebpf")]
        {
            let metrics = self.udp_state_metrics_map_id.map(|map_id| {
                dae_ebpf_support::read_aya_udp_state_metrics_by_id(map_id).map(|metrics| {
                    json!({
                        "stateCreatedTotal": metrics.state_created_total,
                        "stateRefreshTotal": metrics.state_refresh_total,
                        "insertFailureTotal": metrics.insert_failure_total,
                        "postInsertLookupFailureTotal": metrics.post_insert_lookup_failure_total,
                        "timerInitFailureTotal": metrics.timer_init_failure_total,
                        "timerCallbackFailureTotal": metrics.timer_callback_failure_total,
                        "timerStartFailureTotal": metrics.timer_start_failure_total,
                    })
                })
            });
            // tproxy redirect failure counters (sk_assign / skb_store_bytes).
            // Optional: the map exists on the current object, but reading is
            // best-effort so a transient fd failure does not fail the whole
            // metrics report.
            let tproxy_metrics = self.tproxy_metrics_map_id.map(|map_id| {
                match dae_ebpf_support::read_aya_tproxy_metrics_by_id(map_id) {
                    Ok(metrics) => json!({
                        "skAssignFailureTotal": metrics.sk_assign_failure_total,
                        "listenerNotReadyTotal": metrics.listener_not_ready_total,
                        "listenerLookupMissTotal": metrics.listener_lookup_miss_total,
                        "fragmentForwardMissTotal": metrics.fragment_forward_miss_total,
                        "fragmentForwardExpiredTotal": metrics.fragment_forward_expired_total,
                        "fragmentReplyMissTotal": metrics.fragment_reply_miss_total,
                        "fragmentReplyExpiredTotal": metrics.fragment_reply_expired_total,
                        "fragmentUpdateFailureTotal": metrics.fragment_update_failure_total,
                        "redirectPrepStoreFailureTotal": metrics.redirect_prep_store_failure_total,
                        "redirectRestoreStoreFailureTotal": metrics.redirect_restore_store_failure_total,
                        "redirectTrackUpdateFailureTotal": metrics.redirect_track_update_failure_total,
                        "redirectPeerLookupMissTotal": metrics.redirect_peer_lookup_miss_total,
                        "redirectPeerAbiMismatchTotal": metrics.redirect_peer_abi_mismatch_total,
                        "redirectReturnLookupMissTotal": metrics.redirect_return_lookup_miss_total,
                        "redirectReturnAbiMismatchTotal": metrics.redirect_return_abi_mismatch_total,
                    }),
                    Err(error) => json!({
                        "status": "error",
                        "error": error,
                    }),
                }
            });
            match metrics {
                Some(Ok(metrics)) => json!({
                    "status": "pass",
                    "mapProfile": self.map_profile.map(RuntimeMapProfile::name),
                    "mapProfileSource": self.map_profile_source,
                    "udpStateCapacity": self.udp_state_capacity,
                    "udpStateIdleTimeoutNs": self.map_profile.map(|profile| profile.udp_state_idle_timeout_ns().to_string()),
                    "udpStateSaturationPolicy": "fail-closed",
                    "redirectTrackAbiVersion": REDIRECT_TRACK_ABI_VERSION,
                    "redirectTrackGeneration": self.redirect_generation.map(|generation| generation.to_string()),
                    "redirectTrackMigration": "fresh-unpinned-map-per-runtime",
                    "udpStateMetrics": metrics,
                    "udpPressure": self.udp_pressure_map_id.and_then(pressure_snapshot),
                    "tproxyMetrics": tproxy_metrics,
                }),
                Some(Err(error)) => json!({
                    "status": "error",
                    "error": error,
                    "mapProfile": self.map_profile.map(RuntimeMapProfile::name),
                    "udpStateCapacity": self.udp_state_capacity,
                    "udpStateSaturationPolicy": "fail-closed",
                    "redirectTrackAbiVersion": REDIRECT_TRACK_ABI_VERSION,
                    "redirectTrackGeneration": self.redirect_generation.map(|generation| generation.to_string()),
                    "tproxyMetrics": tproxy_metrics,
                }),
                None => json!({
                    "status": "unavailable",
                    "mapProfile": self.map_profile.map(RuntimeMapProfile::name),
                    "udpStateSaturationPolicy": "fail-closed",
                    "redirectTrackAbiVersion": REDIRECT_TRACK_ABI_VERSION,
                    "redirectTrackGeneration": self.redirect_generation.map(|generation| generation.to_string()),
                    "tproxyMetrics": tproxy_metrics,
                }),
            }
        }
        #[cfg(not(feature = "native-ebpf"))]
        {
            let _ = self;
            json!({
                "status": "unavailable",
                "reason": "native eBPF support is not compiled",
            })
        }
    }
}

#[cfg(feature = "native-ebpf")]
fn pressure_snapshot(id: u32) -> Option<Value> {
    use dae_ebpf_support::{ValidatedRuntimeMapHandle, abi::BpfUdpPressure};
    let map = ValidatedRuntimeMapHandle::open_by_id(id).ok()?;
    let read = |row: u32| {
        let mut bytes = [0u8; size_of::<BpfUdpPressure>()];
        map.lookup_elem_bytes(&row.to_ne_bytes(), &mut bytes).ok()?;
        // SAFETY: fixed-size repr(C) consisting solely of unsigned integers.
        let p = unsafe { bytes.as_ptr().cast::<BpfUdpPressure>().read_unaligned() };
        Some(json!({
            "capacity": p.capacity,
            "occupied": p.occupied(),
            "pending": p.pending,
            "peak": p.peak,
            "dnsReserve": p.capacity >> 8,
            "expiredTotal": p.expired,
            "abandonedTotal": p.abandoned,
            "reserveRejectedTotal": p.reserved_rejects,
            "fullTotal": p.full,
            "noMemoryTotal": p.no_memory,
            "otherErrorsTotal": p.other_errors,
        }))
    };
    Some(json!({"direction": read(0)?, "reply": read(1)?}))
}
